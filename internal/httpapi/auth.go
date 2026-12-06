package httpapi

import (
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"net/http"
	"net/mail"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/aaravpanchalijs-code/secure-password-manager/internal/security"
	"github.com/aaravpanchalijs-code/secure-password-manager/internal/session"
	"github.com/aaravpanchalijs-code/secure-password-manager/internal/store"
)

var usernamePattern = regexp.MustCompile(`^[a-zA-Z0-9._-]{3,32}$`)

type credentials struct {
	Username string `json:"username,omitempty"`
	Email    string `json:"email"`
	Password string `json:"password"`
}

func (a *API) signUp(w http.ResponseWriter, r *http.Request) {
	var input credentials
	if err := decodeJSON(w, r, &input); err != nil {
		writeError(w, http.StatusBadRequest, "Enter valid account details.")
		return
	}
	input.Username = strings.ToLower(strings.TrimSpace(input.Username))
	input.Email = strings.ToLower(strings.TrimSpace(input.Email))
	if !usernamePattern.MatchString(input.Username) || !validEmail(input.Email) || utf8.RuneCountInString(input.Password) < 12 || len(input.Password) > 1024 {
		writeError(w, http.StatusBadRequest, "Use a 3–32 character username, a valid email, and an account password with at least 12 characters.")
		return
	}

	passwordHash, err := security.HashPassword(input.Password)
	if err != nil {
		internalError(w, err)
		return
	}
	vaultSalt := make([]byte, 16)
	if _, err := rand.Read(vaultSalt); err != nil {
		internalError(w, err)
		return
	}
	user, err := store.CreateUser(r.Context(), a.db, store.User{
		Username: input.Username, Email: input.Email, PasswordHash: passwordHash, VaultSalt: vaultSalt,
	})
	if err != nil {
		if isConflict(err) || isUniqueViolation(err) {
			writeError(w, http.StatusConflict, "That email or username is already registered.")
			return
		}
		internalError(w, err)
		return
	}
	if err := a.setSession(w, user); err != nil {
		internalError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, sessionResponse(user))
}

func (a *API) login(w http.ResponseWriter, r *http.Request) {
	var input credentials
	if err := decodeJSON(w, r, &input); err != nil {
		writeError(w, http.StatusBadRequest, "Enter your email and account password.")
		return
	}
	input.Email = strings.ToLower(strings.TrimSpace(input.Email))
	if !validEmail(input.Email) || len(input.Password) == 0 || len(input.Password) > 1024 {
		writeError(w, http.StatusUnauthorized, "Email or account password is incorrect.")
		return
	}
	user, err := store.FindUserByEmail(r.Context(), a.db, input.Email)
	if err != nil || !security.VerifyPassword(user.PasswordHash, input.Password) {
		writeError(w, http.StatusUnauthorized, "Email or account password is incorrect.")
		return
	}
	if err := a.setSession(w, user); err != nil {
		internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, sessionResponse(user))
}

func (a *API) logout(w http.ResponseWriter, r *http.Request) {
	a.clearSession(w)
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) currentSession(w http.ResponseWriter, r *http.Request) {
	claims, ok := r.Context().Value(claimsKey).(*session.Claims)
	if !ok {
		writeError(w, http.StatusUnauthorized, "Sign in to continue.")
		return
	}
	var user store.User
	var keyCheck []byte
	err := a.db.QueryRowContext(r.Context(), `SELECT id::text, username, email, vault_salt, key_check_ciphertext, kdf_version FROM users WHERE id = $1::uuid`, claims.Subject).
		Scan(&user.ID, &user.Username, &user.Email, &user.VaultSalt, &keyCheck, &user.KDFVersion)
	if err == sql.ErrNoRows {
		a.clearSession(w)
		writeError(w, http.StatusUnauthorized, "Sign in to continue.")
		return
	}
	if err != nil {
		internalError(w, err)
		return
	}
	user.VaultInitialized = len(keyCheck) > 0
	writeJSON(w, http.StatusOK, sessionResponse(user))
}

type safeUser struct {
	ID       string `json:"id"`
	Username string `json:"username"`
	Email    string `json:"email"`
}

type authResponse struct {
	User             safeUser `json:"user"`
	VaultSalt        string   `json:"vault_salt"`
	VaultInitialized bool     `json:"vault_initialized"`
	KDFVersion       int      `json:"kdf_version"`
}

func sessionResponse(user store.User) authResponse {
	return authResponse{
		User:      safeUser{ID: user.ID, Username: user.Username, Email: user.Email},
		VaultSalt: base64.RawURLEncoding.EncodeToString(user.VaultSalt), VaultInitialized: user.VaultInitialized, KDFVersion: user.KDFVersion,
	}
}

func validEmail(value string) bool {
	if len(value) > 254 {
		return false
	}
	address, err := mail.ParseAddress(value)
	return err == nil && address.Address == value && strings.Contains(value, "@")
}
