#!/usr/bin/env sh
set -eu

cd "$(dirname "$0")/.."
mkdir -p frontend/public
GOOS=js GOARCH=wasm go build -trimpath -o frontend/public/argon2.wasm ./cmd/argon2wasm
cp "$(go env GOROOT)/lib/wasm/wasm_exec.js" frontend/public/wasm_exec.js
