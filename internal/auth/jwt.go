package auth

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// JWTAuthenticator validates JWT tokens from the Authorization header.
// Supports HS256 with a shared secret. RS256/ES256 with JWKS is planned.
type JWTAuthenticator struct {
	secret    []byte
	issuer    string
	algorithm string
}

// JWTConfig configures the JWT authenticator.
type JWTConfig struct {
	Secret    string // Shared secret for HS256.
	Issuer    string // Expected issuer claim.
	Algorithm string // HS256 (default), RS256, ES256.
}

// NewJWTAuthenticator creates a new JWT authenticator.
func NewJWTAuthenticator(cfg JWTConfig) *JWTAuthenticator {
	alg := cfg.Algorithm
	if alg == "" {
		alg = "HS256"
	}
	return &JWTAuthenticator{
		secret:    []byte(cfg.Secret),
		issuer:    cfg.Issuer,
		algorithm: alg,
	}
}

// Name returns "jwt".
func (j *JWTAuthenticator) Name() string { return "jwt" }

// Authenticate validates the JWT from the Authorization: Bearer <token> header.
func (j *JWTAuthenticator) Authenticate(_ context.Context, r *http.Request) (*Identity, error) {
	authHeader := r.Header.Get("Authorization")
	if authHeader == "" {
		return nil, ErrUnauthenticated
	}

	parts := strings.SplitN(authHeader, " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return nil, ErrUnauthenticated
	}

	token := parts[1]
	claims, err := j.validateToken(token)
	if err != nil {
		return nil, err
	}

	// Extract identity from claims.
	identity := &Identity{
		AuthMethod: "jwt",
		Claims:     claims,
	}
	if sub, ok := claims["sub"].(string); ok {
		identity.ID = sub
	}
	if name, ok := claims["name"].(string); ok {
		identity.Username = name
	}
	if role, ok := claims["role"].(string); ok {
		identity.Role = role
	}

	return identity, nil
}

// validateToken performs strict HS256 JWT validation.
func (j *JWTAuthenticator) validateToken(token string) (map[string]interface{}, error) {
	if len(j.secret) == 0 {
		return nil, errors.New("jwt: signing secret is not configured")
	}

	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, ErrTokenInvalid
	}

	// Decode and strictly validate JWT header to prevent alg=none / algorithm confusion.
	headerBytes, err := base64URLDecode(parts[0])
	if err != nil {
		return nil, ErrTokenInvalid
	}
	var header struct {
		Alg string `json:"alg"`
		Typ string `json:"typ"`
	}
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return nil, ErrTokenInvalid
	}
	if header.Alg == "" || !strings.EqualFold(header.Alg, j.algorithm) || strings.EqualFold(header.Alg, "none") {
		return nil, ErrTokenInvalid
	}

	// Verify signature (HS256).
	signingInput := parts[0] + "." + parts[1]
	expectedSig, err := j.computeHS256(signingInput)
	if err != nil {
		return nil, fmt.Errorf("jwt: compute signature: %w", err)
	}

	actualSig := parts[2]
	if !hmac.Equal([]byte(expectedSig), []byte(actualSig)) {
		return nil, ErrTokenInvalid
	}

	// Decode payload.
	payload, err := base64URLDecode(parts[1])
	if err != nil {
		return nil, fmt.Errorf("jwt: decode payload: %w", err)
	}

	var claims map[string]interface{}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, fmt.Errorf("jwt: parse claims: %w", err)
	}

	now := time.Now().Unix()

	// Check expiration (exp).
	if exp, ok := claims["exp"].(float64); ok {
		if now > int64(exp) {
			return nil, ErrTokenExpired
		}
	}

	// Check not-before (nbf) if present.
	if nbf, ok := claims["nbf"].(float64); ok {
		if now < int64(nbf) {
			return nil, ErrTokenInvalid
		}
	}

	// Enforce issuer when configured (missing or mismatched iss must fail).
	if j.issuer != "" {
		iss, ok := claims["iss"].(string)
		if !ok || iss != j.issuer {
			return nil, errors.New("jwt: issuer mismatch")
		}
	}

	return claims, nil
}

// computeHS256 computes the HMAC-SHA256 signature.
func (j *JWTAuthenticator) computeHS256(input string) (string, error) {
	mac := hmac.New(sha256.New, j.secret)
	mac.Write([]byte(input))
	sig := mac.Sum(nil)
	return base64URLEncode(sig), nil
}

// CreateToken creates a signed HS256 JWT token. Useful for testing and bootstrapping.
func (j *JWTAuthenticator) CreateToken(claims map[string]interface{}) (string, error) {
	if len(j.secret) == 0 {
		return "", errors.New("jwt: signing secret is not configured")
	}
	header := map[string]string{"alg": "HS256", "typ": "JWT"}
	headerJSON, _ := json.Marshal(header)
	claimsJSON, _ := json.Marshal(claims)

	headerB64 := base64URLEncode(headerJSON)
	claimsB64 := base64URLEncode(claimsJSON)

	signingInput := headerB64 + "." + claimsB64
	sig, err := j.computeHS256(signingInput)
	if err != nil {
		return "", err
	}

	return signingInput + "." + sig, nil
}

// base64URLEncode encodes bytes to base64url without padding.
func base64URLEncode(data []byte) string {
	return strings.TrimRight(base64.URLEncoding.EncodeToString(data), "=")
}

// base64URLDecode decodes base64url with or without padding.
func base64URLDecode(s string) ([]byte, error) {
	// Add padding if needed.
	switch len(s) % 4 {
	case 2:
		s += "=="
	case 3:
		s += "="
	}
	return base64.URLEncoding.DecodeString(s)
}

// Compile-time interface check.
var _ Authenticator = (*JWTAuthenticator)(nil)
