package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
)

// Every secret has a type prefix so secret scanners (and people) can tell what
// leaked.
const (
	accessPrefix  = "wpa_"
	refreshPrefix = "wpr_"
	keyPrefix     = "wpk_"
	codePrefix    = "wpc_"
	// Client IDs aren't secret.
	clientPrefix = "wpcl_"
)

// newSecret has 256 bits of randomness.
func newSecret(prefix string) string { return prefix + randomString(32) }

func newClientID() string { return clientPrefix + randomString(16) }

func randomString(bytes int) string {
	b := make([]byte, bytes)
	_, _ = rand.Read(b) // never fails
	return base64.RawURLEncoding.EncodeToString(b)
}

// hashSecret is what we store. Secrets are random, so a fast hash is enough.
func hashSecret(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

// pkceChallenge is PKCE's S256 method.
func pkceChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}
