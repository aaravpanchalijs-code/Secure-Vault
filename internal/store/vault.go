package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

type VaultItem struct {
	ID            string    `json:"id"`
	Ciphertext    []byte    `json:"ciphertext"`
	Nonce         []byte    `json:"nonce"`
	CryptoVersion int       `json:"crypto_version"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

func ListVaultItems(ctx context.Context, db *sql.DB, ownerID string) ([]VaultItem, error) {
	rows, err := db.QueryContext(ctx, `
		SELECT id::text, ciphertext, nonce, crypto_version, created_at, updated_at
		FROM vault_items WHERE owner_id = $1::uuid ORDER BY updated_at DESC`, ownerID)
	if err != nil {
		return nil, fmt.Errorf("list vault items: %w", err)
	}
	defer rows.Close()

	items := make([]VaultItem, 0)
	for rows.Next() {
		var item VaultItem
		if err := rows.Scan(&item.ID, &item.Ciphertext, &item.Nonce, &item.CryptoVersion, &item.CreatedAt, &item.UpdatedAt); err != nil {
			return nil, fmt.Errorf("scan vault item: %w", err)
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read vault items: %w", err)
	}
	return items, nil
}

func CreateVaultItem(ctx context.Context, db *sql.DB, ownerID string, item VaultItem) error {
	err := db.QueryRowContext(ctx, `
		INSERT INTO vault_items (id, owner_id, ciphertext, nonce, crypto_version)
		VALUES ($1::uuid, $2::uuid, $3, $4, $5)
		RETURNING created_at, updated_at`, item.ID, ownerID, item.Ciphertext, item.Nonce, item.CryptoVersion).Scan(&item.CreatedAt, &item.UpdatedAt)
	if err != nil {
		return fmt.Errorf("insert vault item: %w", err)
	}
	return nil
}

func UpdateVaultItem(ctx context.Context, db *sql.DB, ownerID, itemID string, item VaultItem) error {
	result, err := db.ExecContext(ctx, `
		UPDATE vault_items SET ciphertext = $1, nonce = $2, crypto_version = $3, updated_at = now()
		WHERE owner_id = $4::uuid AND id = $5::uuid`, item.Ciphertext, item.Nonce, item.CryptoVersion, ownerID, itemID)
	if err != nil {
		return fmt.Errorf("update vault item: %w", err)
	}
	count, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("check vault item update: %w", err)
	}
	if count == 0 {
		return ErrNotFound
	}
	return nil
}

func DeleteVaultItem(ctx context.Context, db *sql.DB, ownerID, itemID string) error {
	result, err := db.ExecContext(ctx, `DELETE FROM vault_items WHERE owner_id = $1::uuid AND id = $2::uuid`, ownerID, itemID)
	if err != nil {
		return fmt.Errorf("delete vault item: %w", err)
	}
	count, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("check vault item delete: %w", err)
	}
	if count == 0 {
		return ErrNotFound
	}
	return nil
}

func IsNotFound(err error) bool { return errors.Is(err, ErrNotFound) }
