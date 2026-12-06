# SecureVault

**A browser-encrypted password vault with a Go API and PostgreSQL storage.**

SecureVault encrypts vault entries in the browser before they reach the API. The Go service handles account authentication, sessions, and encrypted-record storage; it does not receive the vault passphrase or decrypt vault entries.

## Screenshots

### Sign in and unlock

<table>
  <tr>
    <td align="center"><strong>Sign in</strong></td>
    <td align="center"><strong>Unlock vault</strong></td>
  </tr>
  <tr>
    <td><img src="docs/screenshots/sign-in.png" alt="SecureVault sign-in screen" width="100%"></td>
    <td><img src="docs/screenshots/vault-unlock.png" alt="SecureVault vault unlock screen" width="100%"></td>
  </tr>
</table>

### Vault dashboard

<p align="center">
  <img src="docs/screenshots/vault-dashboard.png" alt="SecureVault dashboard showing three saved logins" width="100%">
</p>

## Architecture

```mermaid
flowchart LR
  subgraph Browser[User's browser]
    UI[React and TypeScript UI]
    KDF[Argon2id key derivation<br/>Go compiled to WebAssembly]
    Crypto[Web Crypto API<br/>AES-256-GCM]
    UI -->|Vault passphrase| KDF
    KDF -->|Non-extractable key| Crypto
  end

  subgraph GoApp[Go application]
    HTTP[HTTP server<br/>Static frontend and /api/v1]
    Auth[Authentication API<br/>Argon2id verifier and session cookie]
    Vault[Vault API<br/>Validation and owner checks]
    Store[PostgreSQL repository<br/>Startup migrations]
    HTTP --> Auth
    HTTP --> Vault
    Auth --> Store
    Vault --> Store
  end

  subgraph Database[PostgreSQL]
    Users[(users<br/>identity, verifier, KDF salt,<br/>encrypted key check)]
    Entries[(vault_items<br/>ciphertext, nonce, owner,<br/>version, timestamps)]
  end

  UI -->|Account sign-in| Auth
  Auth -->|HttpOnly session cookie| UI
  UI --> Crypto
  Crypto -->|Ciphertext and nonce only| Vault
  Vault -->|Ciphertext and nonce only| Crypto
  Store --> Users
  Store --> Entries
```

The account password and vault passphrase serve different purposes. The account password is sent to the Go API for sign-in and stored as a one-way Argon2id verifier. The vault passphrase stays in the browser and derives the encryption key locally. Once unlocked, the browser encrypts the complete item—title, website, username, password, and notes—before saving it.

## Features

- Create an account, sign in, and unlock a separate encrypted vault.
- Add, edit, search, reveal, copy, and delete saved logins.
- Generate strong passwords in the browser.
- Encrypt each vault item with AES-256-GCM and a fresh nonce; bind the item ID as authenticated additional data.
- Keep the derived vault key in memory only and lock the vault after 15 minutes of inactivity.
- Store users and encrypted vault records in PostgreSQL with ownership constraints and migrations.

## Encryption and security model

- The vault key is derived from the vault passphrase and a random per-user salt using Argon2id (64 MiB memory, 3 iterations, 1 lane). The key derivation runs in a Go WebAssembly worker so it does not block the UI.
- Web Crypto performs AES-256-GCM encryption and decryption. PostgreSQL stores ciphertext, nonce, and format version; it does not store the vault item fields in plaintext.
- A small encrypted key-check value lets the browser tell a wrong passphrase from an empty vault.
- The session uses an HttpOnly, SameSite=Strict cookie. Set `COOKIE_SECURE=true` when serving over HTTPS.
- Search runs locally after the vault is unlocked because item contents are encrypted at rest.

This design protects vault contents from a database-only disclosure. It does not protect against a compromised server that can serve altered frontend code, a compromised user device, or insecure deployment practices. Use HTTPS in production and treat the frontend build and deployment as security-sensitive. This project has not undergone an independent security audit.

Vault-passphrase recovery and password sharing are not implemented. If the vault passphrase is lost, the encrypted records cannot be recovered by the service. Sharing requires a separate recipient-key design.

## Technology

| Area | Choice |
| --- | --- |
| Frontend | React, TypeScript, Vite |
| Browser cryptography | Web Crypto AES-GCM and Argon2id compiled to WebAssembly from Go |
| Backend | Go `net/http` API |
| Database | PostgreSQL with embedded SQL migrations |
| Authentication | Argon2id password verifier and signed HttpOnly session cookie |
| Local database | Docker Compose |

## Run locally

Requirements: Go 1.25 or newer, Node.js with npm, and Docker Compose.

### 1. Start PostgreSQL

From the repository directory:

```sh
docker compose up -d postgres
```

The Compose service creates a local PostgreSQL database and persists it in the `securevault-postgres` Docker volume.

### 2. Configure the Go server

Create a local environment file if you do not already have one:

```sh
cp -n .env.example .env
```

Edit `.env` and set these values:

```dotenv
DATABASE_URL=postgres://securevault:securevault@localhost:5432/securevault?sslmode=disable
JWT_SECRET=<a randomly generated secret of at least 32 bytes>
PORT=8080
COOKIE_SECURE=false
```

Generate a secret with `openssl rand -base64 32`. If `.env` already exists, `cp -n` leaves it untouched; add the PostgreSQL settings without replacing your existing file. The old MongoDB variables are no longer used.

`COOKIE_SECURE=false` is for local HTTP development only. Use HTTPS and set it to `true` in production. The default Docker Compose database credentials are also for local development only.

### 3. Install frontend dependencies and run

```sh
cd frontend
npm ci
cd ..
make run
```

`make run` builds the browser Argon2id WebAssembly module, builds the production frontend, then starts the Go server. PostgreSQL migrations run at server startup.

Open [http://localhost:8080](http://localhost:8080), create an account, then choose a **vault passphrase**. Use a different secret for account sign-in and vault unlock. Keep the vault passphrase safe: the service cannot reset it.

Stop the Go server with **Ctrl+C**. Stop PostgreSQL with:

```sh
docker compose stop postgres
```

Restart later with `docker compose up -d postgres` followed by `make run`. The Docker volume preserves the database between stops. **Do not run `docker compose down -v` if you want to keep the saved data.**

## Build

```sh
make build
```

This builds the WASM helper and frontend, then compiles the Go server to `bin/securevault`.

## API overview

| Method | Route | Purpose |
| --- | --- | --- |
| `POST` | `/api/v1/auth/signup` | Create an account and session |
| `POST` | `/api/v1/auth/login` | Sign in and create a session |
| `POST` | `/api/v1/auth/logout` | Clear the session cookie |
| `GET` | `/api/v1/auth/session` | Read the active account and public KDF metadata |
| `GET` | `/api/v1/vault/key-check` | Retrieve the encrypted vault key check |
| `PUT` | `/api/v1/vault/key-check` | Initialize the encrypted key check |
| `GET` | `/api/v1/vault/items` | List the account's encrypted records |
| `POST` | `/api/v1/vault/items` | Store a new encrypted record |
| `PUT` | `/api/v1/vault/items/{id}` | Replace an encrypted record |
| `DELETE` | `/api/v1/vault/items/{id}` | Delete an owned record |

Protected routes use the HttpOnly session cookie. Vault endpoints accept and return ciphertext; decryption happens in the browser.

## Project layout

```text
cmd/
  main.go                 Go server entry point
  argon2wasm/             Browser Argon2id helper compiled from Go
internal/
  config/                 Environment configuration
  httpapi/                Versioned routes, middleware, and request handling
  security/               Account password hashing
  session/                Signed session tokens
  store/                  PostgreSQL repository and embedded migrations
frontend/
  src/                    React UI, TypeScript API client, and browser crypto
  public/                 Argon2id WASM runtime and worker
docs/screenshots/         README product screenshots
scripts/                  WASM build script
```

