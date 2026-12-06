package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

var ErrNotFound = errors.New("record not found")
var ErrConflict = errors.New("record already exists")

type User struct {
	ID               string
	Username         string
	Email            string
	PasswordHash     string
	VaultSalt        []byte
	VaultInitialized bool
	KDFVersion       int
}

func CreateUser(ctx context.Context, db *sql.DB, user User) (User, error) {
	var id string
	err := db.QueryRowContext(ctx, `
		INSERT INTO users (username, email, password_hash, vault_salt)
		VALUES ($1, $2, $3, $4)
		RETURNING id::text`, user.Username, user.Email, user.PasswordHash, user.VaultSalt).Scan(&id)
	if err != nil {
		if strings.Contains(err.Error(), "users_email_unique") || strings.Contains(err.Error(), "users_username_unique") {
			return User{}, ErrConflict
		}
		return User{}, fmt.Errorf("insert user: %w", err)
	}
	user.ID = id
	user.KDFVersion = 1
	return user, nil
}

func FindUserByEmail(ctx context.Context, db *sql.DB, email string) (User, error) {
	var user User
	err := db.QueryRowContext(ctx, `
		SELECT id::text, username, email, password_hash, vault_salt, key_check_ciphertext IS NOT NULL, kdf_version
		FROM users WHERE email = $1`, email).Scan(&user.ID, &user.Username, &user.Email, &user.PasswordHash, &user.VaultSalt, &user.VaultInitialized, &user.KDFVersion)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrNotFound
	}
	if err != nil {
		return User{}, fmt.Errorf("find user: %w", err)
	}
	return user, nil
}

func SaveKeyCheck(ctx context.Context, db *sql.DB, userID string, ciphertext, nonce []byte) error {
	result, err := db.ExecContext(ctx, `
		UPDATE users SET key_check_ciphertext = $1, key_check_nonce = $2
		WHERE id = $3::uuid AND key_check_ciphertext IS NULL`, ciphertext, nonce, userID)
	if err != nil {
		return fmt.Errorf("save vault key check: %w", err)
	}
	count, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("check vault key setup: %w", err)
	}
	if count == 0 {
		return ErrConflict
	}
	return nil
}

func GetKeyCheck(ctx context.Context, db *sql.DB, userID string) ([]byte, []byte, error) {
	var ciphertext, nonce []byte
	err := db.QueryRowContext(ctx, `SELECT key_check_ciphertext, key_check_nonce FROM users WHERE id = $1::uuid`, userID).Scan(&ciphertext, &nonce)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, ErrNotFound
	}
	if err != nil {
		return nil, nil, fmt.Errorf("read vault key check: %w", err)
	}
	if len(ciphertext) == 0 || len(nonce) == 0 {
		return nil, nil, ErrNotFound
	}
	return ciphertext, nonce, nil
}
