package security

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
)

const (
	passwordMemoryKiB = 64 * 1024
	passwordRounds    = 3
	passwordThreads   = 2
	passwordKeyBytes  = 32
)

func HashPassword(password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generate password salt: %w", err)
	}
	hash := argon2.IDKey([]byte(password), salt, passwordRounds, passwordMemoryKiB, passwordThreads, passwordKeyBytes)
	return fmt.Sprintf("argon2id$v=19$m=%d,t=%d,p=%d$%s$%s", passwordMemoryKiB, passwordRounds, passwordThreads,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(hash)), nil
}

func VerifyPassword(encoded, password string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 5 || parts[0] != "argon2id" || parts[1] != "v=19" {
		return false
	}
	params := strings.Split(parts[2], ",")
	if len(params) != 3 {
		return false
	}
	memory, okM := parseParam(params[0], "m=")
	rounds, okT := parseParam(params[1], "t=")
	threads, okP := parseParam(params[2], "p=")
	if !okM || !okT || !okP || memory < 19*1024 || memory > 256*1024 || rounds < 2 || rounds > 10 || threads < 1 || threads > 8 {
		return false
	}
	return verifyEncodedHash(parts, password, memory, rounds, uint8(threads))
}

func verifyEncodedHash(parts []string, password string, memory, rounds uint32, threads uint8) bool {
	// Keep the format parser explicit so a corrupt database row fails closed.
	salt, err := base64.RawStdEncoding.DecodeString(parts[3])
	if err != nil || len(salt) < 16 || len(salt) > 64 {
		return false
	}
	expected, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(expected) != passwordKeyBytes {
		return false
	}
	actual := argon2.IDKey([]byte(password), salt, rounds, memory, threads, uint32(len(expected)))
	return subtle.ConstantTimeCompare(actual, expected) == 1
}

func parseParam(value, prefix string) (uint32, bool) {
	if !strings.HasPrefix(value, prefix) {
		return 0, false
	}
	n, err := strconv.ParseUint(strings.TrimPrefix(value, prefix), 10, 32)
	return uint32(n), err == nil
}
