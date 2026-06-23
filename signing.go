package trustplane

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

type ProofInput struct {
	Request       RequestInput
	PassportToken string
	PrivateKey    ed25519.PrivateKey
	KeyID         string
	SignerClass   string
}

type SignedRequest struct {
	TranscriptSHA256 string
	BodySHA256       string
	Headers          map[string]string
	CanonicalLines   []string
	KeyID            string
	SignerClass      string
}

func SignRequest(input ProofInput) (*SignedRequest, error) {
	token := strings.TrimSpace(input.PassportToken)
	if token == "" {
		return nil, errors.New("missing_passport_token")
	}
	if len(input.PrivateKey) == 0 {
		return nil, errors.New("missing_private_key")
	}
	if l := len(input.PrivateKey); l != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("invalid_private_key_size: %d", l)
	}

	claims, err := parsePassportBinding(token)
	if err != nil {
		return nil, err
	}
	if err := validatePassportBinding(claims, input.PrivateKey); err != nil {
		return nil, err
	}
	if err := validateSigningConsistency(input, claims); err != nil {
		return nil, err
	}

	req := input.Request
	req.Audience = claims.Audience
	req.PassportJTI = claims.JTI
	req.IssuedAt = time.Time{}
	req.IssuedAtUnix = claims.IssuedAt
	req.KeyBinding = SoftwareKeyBinding

	material, err := BuildRequest(req)
	if err != nil {
		return nil, err
	}
	digest, err := hex.DecodeString(material.TranscriptSHA256)
	if err != nil {
		return nil, err
	}

	return &SignedRequest{
		TranscriptSHA256: material.TranscriptSHA256,
		BodySHA256:       material.BodySHA256,
		Headers: map[string]string{
			HeaderAuthorization:    DefaultAuthorizationType + " " + token,
			HeaderTranscriptSHA256: material.TranscriptSHA256,
			HeaderProof:            base64.RawURLEncoding.EncodeToString(ed25519.Sign(input.PrivateKey, digest)),
			HeaderNonce:            strings.TrimSpace(req.Nonce),
			HeaderBodySHA256:       material.BodySHA256,
		},
		CanonicalLines: append([]string(nil), material.CanonicalLines...),
		KeyID:          claims.KeyID,
		SignerClass:    SoftwareKeyBinding,
	}, nil
}

type passportBinding struct {
	Audience        string
	JTI             string
	IssuedAt        int64
	KeyID           string
	KeyBinding      string
	PublicKeyB64URL string
}

func parsePassportBinding(token string) (passportBinding, error) {
	parts := strings.Split(token, ".")
	if len(parts) < 2 {
		return passportBinding{}, errors.New("invalid_passport_token")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return passportBinding{}, fmt.Errorf("invalid_passport_token: %w", err)
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		return passportBinding{}, fmt.Errorf("invalid_passport_token: %w", err)
	}
	cnf, _ := claims["cnf"].(map[string]any)
	issuedAt, ok := numericUnix(claims["iat"])
	if !ok {
		return passportBinding{}, errors.New("passport_missing_iat")
	}
	return passportBinding{
		Audience:        audienceString(claims["aud"]),
		JTI:             claimString(claims["jti"]),
		IssuedAt:        issuedAt,
		KeyID:           claimString(cnf["kid"]),
		KeyBinding:      claimString(cnf["key_binding"]),
		PublicKeyB64URL: claimString(cnf["public_key_b64url"]),
	}, nil
}

func validatePassportBinding(claims passportBinding, privateKey ed25519.PrivateKey) error {
	for name, value := range map[string]string{
		"aud":                   claims.Audience,
		"jti":                   claims.JTI,
		"cnf_kid":               claims.KeyID,
		"cnf_key_binding":       claims.KeyBinding,
		"cnf_public_key_b64url": claims.PublicKeyB64URL,
	} {
		if strings.TrimSpace(value) == "" {
			return fmt.Errorf("passport_missing_%s", name)
		}
		if value != strings.TrimSpace(value) {
			return fmt.Errorf("passport_non_canonical_%s", name)
		}
	}
	if claims.KeyBinding != SoftwareKeyBinding {
		return errors.New("local_raw_key_supports_only_software_key_binding")
	}

	publicKey, err := base64.RawURLEncoding.DecodeString(claims.PublicKeyB64URL)
	if err != nil {
		return fmt.Errorf("invalid_cnf_public_key_b64url: %w", err)
	}
	if base64.RawURLEncoding.EncodeToString(publicKey) != claims.PublicKeyB64URL {
		return errors.New("non_canonical_cnf_public_key_b64url")
	}
	if len(publicKey) != ed25519.PublicKeySize {
		return fmt.Errorf("invalid_cnf_public_key_size: %d", len(publicKey))
	}
	privatePublicKey := privateKey.Public().(ed25519.PublicKey)
	if !bytes.Equal(publicKey, privatePublicKey) {
		return errors.New("cnf_public_key_mismatch")
	}
	return nil
}

func validateSigningConsistency(input ProofInput, claims passportBinding) error {
	if err := validateOptionalSoftware("request_key_binding", input.Request.KeyBinding); err != nil {
		return err
	}
	if err := validateOptionalSoftware("signer_class", input.SignerClass); err != nil {
		return err
	}
	if value := strings.TrimSpace(input.Request.Audience); value != "" && value != claims.Audience {
		return errors.New("passport_audience_mismatch")
	}
	if value := strings.TrimSpace(input.Request.PassportJTI); value != "" && value != claims.JTI {
		return errors.New("passport_jti_mismatch")
	}
	if input.Request.IssuedAtUnix != 0 && input.Request.IssuedAtUnix != claims.IssuedAt {
		return errors.New("passport_iat_mismatch")
	}
	if !input.Request.IssuedAt.IsZero() && input.Request.IssuedAt.UTC().Unix() != claims.IssuedAt {
		return errors.New("passport_iat_mismatch")
	}
	if value := strings.TrimSpace(input.KeyID); value != "" && value != claims.KeyID {
		return errors.New("passport_cnf_kid_mismatch")
	}
	return nil
}

func validateOptionalSoftware(_ string, value string) error {
	if strings.TrimSpace(value) == "" {
		return nil
	}
	if value != SoftwareKeyBinding {
		return errors.New("local_raw_key_supports_only_software_key_binding")
	}
	return nil
}

func claimString(raw any) string {
	if value, ok := raw.(string); ok {
		return value
	}
	return ""
}

func audienceString(raw any) string {
	if value := claimString(raw); value != "" {
		return value
	}
	values, ok := raw.([]any)
	if !ok || len(values) == 0 {
		return ""
	}
	return claimString(values[0])
}

func numericUnix(raw any) (int64, bool) {
	switch value := raw.(type) {
	case float64:
		if value <= 0 || value != float64(int64(value)) {
			return 0, false
		}
		return int64(value), true
	case int64:
		return value, value > 0
	case int:
		return int64(value), value > 0
	case json.Number:
		parsed, err := value.Int64()
		return parsed, err == nil && parsed > 0
	default:
		return 0, false
	}
}
