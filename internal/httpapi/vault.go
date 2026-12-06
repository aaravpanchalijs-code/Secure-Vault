package httpapi

import (
	"database/sql"
	"encoding/base64"
	"net/http"
	"regexp"

	"github.com/aaravpanchalijs-code/secure-password-manager/internal/session"
	"github.com/aaravpanchalijs-code/secure-password-manager/internal/store"
)

var uuidPattern = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

type encryptedItem struct {
	ID            string `json:"id"`
	Ciphertext    string `json:"ciphertext"`
	Nonce         string `json:"nonce"`
	CryptoVersion int    `json:"crypto_version"`
}

func (a *API) listVaultItems(w http.ResponseWriter, r *http.Request) {
	claims, ok := claimsFrom(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "Sign in to continue.")
		return
	}
	items, err := store.ListVaultItems(r.Context(), a.db, claims.Subject)
	if err != nil {
		internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, items)
}

func (a *API) getKeyCheck(w http.ResponseWriter, r *http.Request) {
	claims, ok := claimsFrom(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "Sign in to continue.")
		return
	}
	ciphertext, nonce, err := store.GetKeyCheck(r.Context(), a.db, claims.Subject)
	if err != nil {
		if isNotFound(err) {
			writeError(w, http.StatusNotFound, "Vault passphrase is not set up yet.")
			return
		}
		internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ciphertext":     base64.StdEncoding.EncodeToString(ciphertext),
		"nonce":          base64.StdEncoding.EncodeToString(nonce),
		"crypto_version": 1,
	})
}

func (a *API) saveKeyCheck(w http.ResponseWriter, r *http.Request) {
	claims, ok := claimsFrom(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "Sign in to continue.")
		return
	}
	var input struct {
		Ciphertext    string `json:"ciphertext"`
		Nonce         string `json:"nonce"`
		CryptoVersion int    `json:"crypto_version"`
	}
	if err := decodeJSON(w, r, &input); err != nil || input.CryptoVersion != 1 {
		writeError(w, http.StatusBadRequest, "Vault key check is invalid.")
		return
	}
	ciphertext, err := base64.StdEncoding.DecodeString(input.Ciphertext)
	if err != nil || len(ciphertext) < 16 || len(ciphertext) > 256 {
		writeError(w, http.StatusBadRequest, "Vault key check is invalid.")
		return
	}
	nonce, err := base64.StdEncoding.DecodeString(input.Nonce)
	if err != nil || len(nonce) != 12 {
		writeError(w, http.StatusBadRequest, "Vault key check is invalid.")
		return
	}
	if err := store.SaveKeyCheck(r.Context(), a.db, claims.Subject, ciphertext, nonce); err != nil {
		if isConflict(err) {
			writeError(w, http.StatusConflict, "Vault passphrase is already set up.")
			return
		}
		internalError(w, err)
		return
	}
	w.WriteHeader(http.StatusCreated)
}

func (a *API) createVaultItem(w http.ResponseWriter, r *http.Request) {
	claims, ok := claimsFrom(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "Sign in to continue.")
		return
	}
	var input encryptedItem
	if err := decodeJSON(w, r, &input); err != nil {
		writeError(w, http.StatusBadRequest, "The encrypted item is invalid.")
		return
	}
	item, err := parseEncryptedItem(input)
	if err != nil {
		writeError(w, http.StatusBadRequest, "The encrypted item is invalid.")
		return
	}
	if err := store.CreateVaultItem(r.Context(), a.db, claims.Subject, item); err != nil {
		if isUniqueViolation(err) {
			writeError(w, http.StatusConflict, "That vault item already exists.")
			return
		}
		internalError(w, err)
		return
	}
	w.WriteHeader(http.StatusCreated)
}

func (a *API) updateVaultItem(w http.ResponseWriter, r *http.Request) {
	claims, ok := claimsFrom(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "Sign in to continue.")
		return
	}
	id := r.PathValue("id")
	if !uuidPattern.MatchString(id) {
		writeError(w, http.StatusBadRequest, "The vault item ID is invalid.")
		return
	}
	var input encryptedItem
	if err := decodeJSON(w, r, &input); err != nil || input.ID != id {
		writeError(w, http.StatusBadRequest, "The encrypted item is invalid.")
		return
	}
	item, err := parseEncryptedItem(input)
	if err != nil {
		writeError(w, http.StatusBadRequest, "The encrypted item is invalid.")
		return
	}
	if err := store.UpdateVaultItem(r.Context(), a.db, claims.Subject, id, item); err != nil {
		if isNotFound(err) {
			writeError(w, http.StatusNotFound, "Vault item not found.")
			return
		}
		internalError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) deleteVaultItem(w http.ResponseWriter, r *http.Request) {
	claims, ok := claimsFrom(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "Sign in to continue.")
		return
	}
	id := r.PathValue("id")
	if !uuidPattern.MatchString(id) {
		writeError(w, http.StatusBadRequest, "The vault item ID is invalid.")
		return
	}
	if err := store.DeleteVaultItem(r.Context(), a.db, claims.Subject, id); err != nil {
		if isNotFound(err) {
			writeError(w, http.StatusNotFound, "Vault item not found.")
			return
		}
		internalError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func claimsFrom(r *http.Request) (*session.Claims, bool) {
	claims, ok := r.Context().Value(claimsKey).(*session.Claims)
	return claims, ok && claims.Subject != ""
}

func parseEncryptedItem(input encryptedItem) (store.VaultItem, error) {
	if !uuidPattern.MatchString(input.ID) || input.CryptoVersion != 1 {
		return store.VaultItem{}, sql.ErrNoRows
	}
	ciphertext, err := base64.StdEncoding.DecodeString(input.Ciphertext)
	if err != nil || len(ciphertext) < 16 || len(ciphertext) > 768*1024 {
		return store.VaultItem{}, sql.ErrNoRows
	}
	nonce, err := base64.StdEncoding.DecodeString(input.Nonce)
	if err != nil || len(nonce) != 12 {
		return store.VaultItem{}, sql.ErrNoRows
	}
	return store.VaultItem{ID: input.ID, Ciphertext: ciphertext, Nonce: nonce, CryptoVersion: input.CryptoVersion}, nil
}
