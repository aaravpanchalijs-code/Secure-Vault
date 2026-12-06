export interface User {
  id: string;
  username: string;
  email: string;
}

export interface AccountSession {
  user: User;
  vault_salt: string;
  vault_initialized: boolean;
  kdf_version: number;
}

export interface EncryptedItem {
  id: string;
  ciphertext: string;
  nonce: string;
  crypto_version: number;
  created_at?: string;
  updated_at?: string;
}

export interface VaultItem {
  id: string;
  title: string;
  website: string;
  username: string;
  password: string;
  notes: string;
  updated_at?: string;
  corrupted?: boolean;
}
