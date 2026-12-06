CREATE TABLE users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    username TEXT NOT NULL,
    email TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    vault_salt BYTEA NOT NULL CHECK (octet_length(vault_salt) = 16),
    kdf_version SMALLINT NOT NULL DEFAULT 1 CHECK (kdf_version = 1),
    key_check_ciphertext BYTEA,
    key_check_nonce BYTEA CHECK (key_check_nonce IS NULL OR octet_length(key_check_nonce) = 12),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT users_username_unique UNIQUE (username),
    CONSTRAINT users_email_unique UNIQUE (email)
);

CREATE TABLE vault_items (
    id UUID PRIMARY KEY,
    owner_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    ciphertext BYTEA NOT NULL CHECK (octet_length(ciphertext) >= 16),
    nonce BYTEA NOT NULL CHECK (octet_length(nonce) = 12),
    crypto_version SMALLINT NOT NULL CHECK (crypto_version = 1),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX vault_items_owner_updated_idx ON vault_items (owner_id, updated_at DESC);
