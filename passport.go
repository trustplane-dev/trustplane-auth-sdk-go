package trustplane

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

const DefaultPassportTTL = 10 * time.Minute

// PassportOptions describes a short-lived, locally issued TrustPlane
// passport. Private key bytes never appear in the result.
type PassportOptions struct {
	Issuer      string
	Subject     string
	Audience    string
	TrustDomain string
	KeyID       string
	PrivateKey  ed25519.PrivateKey
	TTL         time.Duration
	Now         time.Time
	JTI         string
	Random      io.Reader
}

type IssuedPassport struct {
	Token         string
	Issuer        string
	Subject       string
	Audience      string
	TrustDomain   string
	KeyID         string
	JTI           string
	IssuedAt      time.Time
	ExpiresAt     time.Time
	PublicKeyB64  string
	KeyBinding    string
	PassportShape string
}

// IssuePassport creates the same passport-v0.1 shape used by the current
// TrustPlane CLI for an enrolled software Ed25519 key.
func IssuePassport(input PassportOptions) (*IssuedPassport, error) {
	for name, value := range map[string]string{
		"issuer": input.Issuer, "subject": input.Subject, "audience": input.Audience,
		"trust_domain": input.TrustDomain, "kid": input.KeyID,
	} {
		if strings.TrimSpace(value) == "" {
			return nil, fmt.Errorf("missing_%s", name)
		}
		if value != strings.TrimSpace(value) {
			return nil, fmt.Errorf("non_canonical_%s", name)
		}
	}
	if len(input.PrivateKey) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("invalid_private_key_size: %d", len(input.PrivateKey))
	}
	ttl := input.TTL
	if ttl == 0 {
		ttl = DefaultPassportTTL
	}
	if ttl <= 0 {
		return nil, errors.New("invalid_passport_ttl")
	}
	now := input.Now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	jti := strings.TrimSpace(input.JTI)
	if jti == "" {
		random := input.Random
		if random == nil {
			random = rand.Reader
		}
		raw := make([]byte, 16)
		if _, err := io.ReadFull(random, raw); err != nil {
			return nil, fmt.Errorf("passport_jti_generation_failed: %w", err)
		}
		jti = "jti-" + base64.RawURLEncoding.EncodeToString(raw)
	}
	publicKey := input.PrivateKey.Public().(ed25519.PublicKey)
	publicKeyB64 := base64.RawURLEncoding.EncodeToString(publicKey)
	header, err := json.Marshal(struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
		Typ string `json:"typ"`
	}{Alg: "EdDSA", Kid: input.KeyID, Typ: "JWT"})
	if err != nil {
		return nil, err
	}
	claims, err := json.Marshal(struct {
		Issuer       string            `json:"iss"`
		Subject      string            `json:"sub"`
		Audience     string            `json:"aud"`
		IssuedAt     int64             `json:"iat"`
		ExpiresAt    int64             `json:"exp"`
		JTI          string            `json:"jti"`
		TrustDomain  string            `json:"trust_domain"`
		Confirmation map[string]string `json:"cnf"`
	}{
		Issuer: input.Issuer, Subject: input.Subject, Audience: input.Audience,
		IssuedAt: now.Unix(), ExpiresAt: now.Add(ttl).Unix(), JTI: jti,
		TrustDomain: input.TrustDomain,
		Confirmation: map[string]string{
			"kid": publicKeyB64, "public_key_b64url": publicKeyB64, "key_binding": SoftwareKeyBinding,
		},
	})
	if err != nil {
		return nil, err
	}
	unsigned := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(claims)
	token := unsigned + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(input.PrivateKey, []byte(unsigned)))
	return &IssuedPassport{
		Token: token, Issuer: input.Issuer, Subject: input.Subject, Audience: input.Audience,
		TrustDomain: input.TrustDomain, KeyID: input.KeyID, JTI: jti, IssuedAt: now,
		ExpiresAt: now.Add(ttl), PublicKeyB64: publicKeyB64, KeyBinding: SoftwareKeyBinding,
		PassportShape: "passport-v0.1",
	}, nil
}
