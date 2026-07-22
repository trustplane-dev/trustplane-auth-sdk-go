package trustplane

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

type LocalEd25519Key struct {
	PrivateKey           ed25519.PrivateKey
	PrivateKeyB64URL     string
	PublicKeyB64URL      string
	PublicKeyFingerprint string
	KeyBinding           string
}

// ParsePrivateKeyBase64URL reads both the 64-byte format written by the
// current CLI and a 32-byte Ed25519 seed. The encoding must be canonical.
func ParsePrivateKeyBase64URL(value string) (ed25519.PrivateKey, error) {
	canonical := strings.TrimSpace(value)
	if canonical == "" {
		return nil, errors.New("invalid_private_key_base64url")
	}
	decoded, err := base64.RawURLEncoding.DecodeString(canonical)
	if err != nil {
		return nil, errors.New("invalid_private_key_base64url")
	}
	if base64.RawURLEncoding.EncodeToString(decoded) != canonical {
		return nil, errors.New("non_canonical_private_key_base64url")
	}
	switch len(decoded) {
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(decoded), nil
	case ed25519.PrivateKeySize:
		derived := ed25519.NewKeyFromSeed(decoded[:ed25519.SeedSize])
		if !derived.Public().(ed25519.PublicKey).Equal(ed25519.PublicKey(decoded[ed25519.SeedSize:])) {
			return nil, errors.New("private_key_public_key_mismatch")
		}
		return derived, nil
	default:
		return nil, fmt.Errorf("invalid_private_key_size: %d", len(decoded))
	}
}

func ExportLocalEd25519Key(privateKey ed25519.PrivateKey) (*LocalEd25519Key, error) {
	if len(privateKey) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("invalid_private_key_size: %d", len(privateKey))
	}
	publicKey := privateKey.Public().(ed25519.PublicKey)
	fingerprint := sha256.Sum256(publicKey)
	return &LocalEd25519Key{
		PrivateKey:           append(ed25519.PrivateKey(nil), privateKey...),
		PrivateKeyB64URL:     base64.RawURLEncoding.EncodeToString(privateKey),
		PublicKeyB64URL:      base64.RawURLEncoding.EncodeToString(publicKey),
		PublicKeyFingerprint: "sha256:" + hex.EncodeToString(fingerprint[:]),
		KeyBinding:           SoftwareKeyBinding,
	}, nil
}

func GenerateLocalEd25519Key() (*LocalEd25519Key, error) {
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return ExportLocalEd25519Key(privateKey)
}
