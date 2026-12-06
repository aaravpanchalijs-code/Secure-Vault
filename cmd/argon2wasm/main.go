//go:build js && wasm

package main

import (
	"encoding/base64"
	"syscall/js"

	"golang.org/x/crypto/argon2"
)

func main() {
	js.Global().Set("deriveVaultKey", js.FuncOf(func(_ js.Value, args []js.Value) any {
		if len(args) != 2 {
			return ""
		}
		passphrase := args[0].String()
		salt, err := base64.RawURLEncoding.DecodeString(args[1].String())
		if err != nil || len(salt) != 16 || len(passphrase) < 12 {
			return ""
		}
		key := argon2.IDKey([]byte(passphrase), salt, 3, 64*1024, 1, 32)
		return base64.RawURLEncoding.EncodeToString(key)
	}))
	select {}
}
