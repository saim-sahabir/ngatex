package auth

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"strings"

	"golang.org/x/crypto/bcrypt"
)

const bcryptCost = 12

// HashPassword hashes a plaintext password using bcrypt with a per-password
// random salt (cost 12).
func HashPassword(password string) string {
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcryptCost)
	if err != nil {
		// bcrypt only fails if cost is out of range or password exceeds 72 bytes.
		// For >72-byte passwords, pre-hash with SHA-256 hex (64 bytes) before bcrypt.
		sum := sha256.Sum256([]byte(password))
		prehashed := hex.EncodeToString(sum[:])
		if h2, err2 := bcrypt.GenerateFromPassword([]byte(prehashed), bcryptCost); err2 == nil {
			return "sha256-bcrypt:" + string(h2)
		}
		return ""
	}
	return string(hash)
}

// CheckPasswordHash verifies a raw password against a stored bcrypt hash.
// For backwards compatibility with existing databases, legacy unsalted 64-char
// hex SHA-256 hashes are also verified in constant time.
func CheckPasswordHash(password, hash string) bool {
	if hash == "" {
		return false
	}
	if strings.HasPrefix(hash, "sha256-bcrypt:") {
		sum := sha256.Sum256([]byte(password))
		prehashed := hex.EncodeToString(sum[:])
		return bcrypt.CompareHashAndPassword([]byte(strings.TrimPrefix(hash, "sha256-bcrypt:")), []byte(prehashed)) == nil
	}
	if strings.HasPrefix(hash, "$2a$") || strings.HasPrefix(hash, "$2b$") || strings.HasPrefix(hash, "$2y$") {
		return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
	}
	// Legacy fallback: 64-character hex SHA-256 digest.
	if len(hash) == 64 {
		sum := sha256.Sum256([]byte(password))
		computed := hex.EncodeToString(sum[:])
		return subtle.ConstantTimeCompare([]byte(computed), []byte(hash)) == 1
	}
	return false
}
