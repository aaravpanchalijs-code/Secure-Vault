package httpapi

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/aaravpanchalijs-code/secure-password-manager/internal/config"
	"github.com/aaravpanchalijs-code/secure-password-manager/internal/session"
	"github.com/aaravpanchalijs-code/secure-password-manager/internal/store"
)

type API struct {
	db  *sql.DB
	cfg config.Config
}

func New(db *sql.DB, cfg config.Config) *API { return &API{db: db, cfg: cfg} }

func (a *API) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/auth/signup", a.signUp)
	mux.HandleFunc("POST /api/v1/auth/login", a.login)
	mux.HandleFunc("POST /api/v1/auth/logout", a.logout)
	mux.Handle("GET /api/v1/auth/session", a.auth(http.HandlerFunc(a.currentSession)))
	mux.Handle("GET /api/v1/vault/items", a.auth(http.HandlerFunc(a.listVaultItems)))
	mux.Handle("GET /api/v1/vault/key-check", a.auth(http.HandlerFunc(a.getKeyCheck)))
	mux.Handle("PUT /api/v1/vault/key-check", a.auth(http.HandlerFunc(a.saveKeyCheck)))
	mux.Handle("POST /api/v1/vault/items", a.auth(http.HandlerFunc(a.createVaultItem)))
	mux.Handle("PUT /api/v1/vault/items/{id}", a.auth(http.HandlerFunc(a.updateVaultItem)))
	mux.Handle("DELETE /api/v1/vault/items/{id}", a.auth(http.HandlerFunc(a.deleteVaultItem)))
	mux.Handle("GET /", http.FileServer(http.Dir("frontend/dist")))
	return a.securityHeaders(mux)
}

type contextKey string

const claimsKey contextKey = "session-claims"

func (a *API) auth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie("securevault_session")
		if err != nil {
			writeError(w, http.StatusUnauthorized, "Sign in to continue.")
			return
		}
		claims, err := session.Parse(cookie.Value, a.cfg.JWTSecret)
		if err != nil {
			a.clearSession(w)
			writeError(w, http.StatusUnauthorized, "Your session has expired. Sign in again.")
			return
		}
		ctx := context.WithValue(r.Context(), claimsKey, claims)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (a *API) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		if a.cfg.CookieSecure {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data:; connect-src 'self'; worker-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"message": message})
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dest any) error {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dest); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return errors.New("multiple JSON values")
	}
	return nil
}

func (a *API) setSession(w http.ResponseWriter, user store.User) error {
	token, expires, err := session.Issue(user.ID, user.Username, a.cfg.JWTSecret)
	if err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{
		Name: "securevault_session", Value: token, Path: "/api/v1", Expires: expires,
		MaxAge: int(time.Until(expires).Seconds()), HttpOnly: true, Secure: a.cfg.CookieSecure,
		SameSite: http.SameSiteStrictMode,
	})
	return nil
}

func (a *API) clearSession(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name: "securevault_session", Value: "", Path: "/api/v1", MaxAge: -1,
		HttpOnly: true, Secure: a.cfg.CookieSecure, SameSite: http.SameSiteStrictMode,
	})
}

func internalError(w http.ResponseWriter, err error) {
	slog.Error("request failed", "error", err)
	writeError(w, http.StatusInternalServerError, "Something went wrong. Please try again.")
}

func isConflict(err error) bool { return errors.Is(err, store.ErrConflict) }

func isNotFound(err error) bool { return errors.Is(err, store.ErrNotFound) }

func isUniqueViolation(err error) bool {
	return strings.Contains(err.Error(), "users_email_unique") || strings.Contains(err.Error(), "users_username_unique")
}
