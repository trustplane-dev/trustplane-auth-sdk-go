package trustplane

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	EnrollmentChallengePath                = "/v1/public/enrollment/challenges"
	EnrollmentSubmissionPath               = "/v1/public/enrollment/submissions"
	EnrollmentStatusPath                   = "/v1/public/enrollment/status/"
	EnrollmentRotationChallengePath        = "/v1/public/enrollment/rotation/challenges"
	EnrollmentRotationSubmissionPath       = "/v1/public/enrollment/rotation/submissions"
	EnrollmentPoPDomain                    = "trustplane-enrollment-pop-v1"
	EnrollmentKeyRotationTranscriptVersion = "trustplane-enrollment-key-rotation-v1"
	MaxEnrollmentResponse                  = 1 << 20
)

type EnrollmentChallenge struct {
	ChallengeID           string `json:"challenge_id"`
	Nonce                 string `json:"nonce"`
	EnrollmentPolicyRef   string `json:"enrollment_policy_ref"`
	SourceKind            string `json:"source_kind"`
	SourceRevisionID      string `json:"source_revision_id"`
	ProofMode             string `json:"proof_mode,omitempty"`
	RequiredProofEncoding string `json:"required_proof_encoding"`
	ExpectedAudience      string `json:"expected_audience,omitempty"`
	PollCapability        string `json:"poll_capability"`
	ExpiresAt             string `json:"expires_at"`
}

// EnrollmentProof holds the exact JSON value expected in the public
// submission's proof field. It is never included in EnrollmentResult.
type EnrollmentProof struct {
	Encoding string
	Value    any
}

func JWTEnrollmentProof(token string) EnrollmentProof {
	return EnrollmentProof{Encoding: "jwt_compact", Value: strings.TrimSpace(token)}
}

func AWSIIDEnrollmentProof(document, signature []byte) EnrollmentProof {
	return EnrollmentProof{Encoding: "aws_iid_base64", Value: map[string]string{
		"document_b64":  base64.StdEncoding.EncodeToString(document),
		"signature_b64": base64.StdEncoding.EncodeToString(signature),
	}}
}

func AzureIMDSEnrollmentProof(pkcs7 []byte, computeMetadata map[string]any) EnrollmentProof {
	return EnrollmentProof{Encoding: "azure_imds_attested_document_base64", Value: map[string]any{
		"pkcs7_b64": base64.StdEncoding.EncodeToString(pkcs7), "compute_metadata": computeMetadata,
	}}
}

type EnrollmentProofProvider func(context.Context, EnrollmentChallenge) (EnrollmentProof, error)

type EnrollmentKeyRotationChallenge struct {
	EnrollmentChallenge
	OldKeyID                   string `json:"old_key_id"`
	OldKeyFingerprintSHA256    string `json:"old_key_fingerprint_sha256"`
	TargetDistributionTargetID string `json:"target_distribution_target_id"`
	TranscriptVersion          string `json:"transcript_version"`
	IssuedAt                   string `json:"issued_at"`
	ClientID                   string `json:"client_id"`
	AuthFleetID                string `json:"auth_fleet_id"`
	AuthSiteID                 string `json:"auth_site_id"`
}

// KeyRotationOptions intentionally requires both private keys. A provider
// proof never substitutes for the active predecessor key's authorization.
type KeyRotationOptions struct {
	ControlURL          string
	EnrollmentPolicyRef string
	Provider            string
	OldKeyID            string
	OldPrivateKey       ed25519.PrivateKey
	NewPrivateKey       ed25519.PrivateKey
	ProofProvider       EnrollmentProofProvider
	WaitForActivation   bool
	NoWaitForActivation bool
	PollInterval        time.Duration
	Timeout             time.Duration
	SubmitAttempts      int
	ClientMetadata      map[string]any
	// OnRotationSubmitted receives sensitive resume material before polling.
	// Persist it only in protected caller state; never log it.
	OnRotationSubmitted func(RotationResume) error
}

// RotationResume is sensitive because PollCapability authorizes exactly one
// status request. It is intentionally separate from log-safe EnrollmentResult.
type RotationResume struct {
	Version        int
	RequestID      string
	PollCapability string
	ExpiresAt      string
}

type EnrollmentOptions struct {
	ControlURL          string
	EnrollmentPolicyRef string
	Provider            string
	PrivateKey          ed25519.PrivateKey
	ProofProvider       EnrollmentProofProvider
	WaitForActivation   bool
	// NoWaitForActivation returns after the accepted submission instead of
	// polling. Waiting for runtime convergence remains the safe default.
	NoWaitForActivation bool
	PollInterval        time.Duration
	Timeout             time.Duration
	SubmitAttempts      int
	ClientMetadata      map[string]any
}

// EnrollmentResult is deliberately safe to log or serialize. It excludes the
// private key, proof, challenge nonce, PoP signature, and poll capability.
type EnrollmentResult struct {
	RequestID                  string `json:"request_id,omitempty"`
	Status                     string `json:"status"`
	DecisionStatus             string `json:"decision_status,omitempty"`
	RuntimeActivationStatus    string `json:"runtime_activation_status,omitempty"`
	ActivationStatus           string `json:"activation_status,omitempty"`
	KeyID                      string `json:"key_id,omitempty"`
	KeyFingerprint             string `json:"key_fingerprint"`
	ExpiresAt                  string `json:"expires_at,omitempty"`
	TargetConfigurationVersion uint64 `json:"target_configuration_version,omitempty"`
}

type EnrollmentClient struct {
	HTTPClient *http.Client
}

type enrollmentStatus struct {
	RequestID                  string `json:"request_id"`
	ID                         string `json:"id"`
	Status                     string `json:"status"`
	State                      string `json:"state"`
	DecisionStatus             string `json:"decision_status"`
	RuntimeActivationStatus    string `json:"runtime_activation_status"`
	ActivationStatus           string `json:"activation_status"`
	CreatedKeyID               string `json:"created_key_id"`
	KeyFingerprint             string `json:"key_fingerprint"`
	KeyExpiresAt               string `json:"key_expires_at"`
	TargetConfigurationVersion uint64 `json:"target_configuration_version"`
}

type EnrollmentError struct {
	Code       string
	StatusCode int
	RetryAfter time.Duration
}

func (e *EnrollmentError) Error() string { return e.Code }

func (c *EnrollmentClient) Enroll(ctx context.Context, input EnrollmentOptions) (*EnrollmentResult, error) {
	if strings.TrimSpace(input.ControlURL) == "" || !exactEnrollmentValue(input.EnrollmentPolicyRef) {
		return nil, errors.New("control_url_and_policy_required")
	}
	if len(input.PrivateKey) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid_private_key_size")
	}
	if input.ProofProvider == nil {
		return nil, errors.New("missing_enrollment_proof_provider")
	}
	provider := strings.ToLower(strings.TrimSpace(input.Provider))
	if expectedProofEncoding(provider) == "" && provider != "azure_instance_identity" {
		return nil, errors.New("unsupported_enrollment_provider")
	}
	base, err := parseEnrollmentURL(input.ControlURL)
	if err != nil {
		return nil, err
	}
	timeout := input.Timeout
	if timeout == 0 {
		timeout = 5 * time.Minute
	}
	if timeout <= 0 {
		return nil, errors.New("invalid_enrollment_timeout")
	}
	if input.PollInterval < 0 {
		return nil, errors.New("invalid_enrollment_poll_interval")
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	publicKey := input.PrivateKey.Public().(ed25519.PublicKey)
	challengeRequest := map[string]any{
		"enrollment_policy_ref": input.EnrollmentPolicyRef,
		"public_key_b64url":     base64.RawURLEncoding.EncodeToString(publicKey),
	}
	if len(input.ClientMetadata) != 0 {
		challengeRequest["client_metadata"] = input.ClientMetadata
	}
	var challenge EnrollmentChallenge
	if err := c.doJSON(ctx, base, http.MethodPost, EnrollmentChallengePath, challengeRequest, "", &challenge); err != nil {
		return nil, err
	}
	if err := validateEnrollmentChallenge(challenge, input.EnrollmentPolicyRef, provider); err != nil {
		return nil, err
	}
	proof, err := input.ProofProvider(ctx, challenge)
	if err != nil {
		return nil, err
	}
	if proof.Encoding != challenge.RequiredProofEncoding || proof.Value == nil {
		return nil, errors.New("enrollment_required_proof_encoding_mismatch")
	}
	pop := ed25519.Sign(input.PrivateKey, EnrollmentPoPTranscript(challenge.ChallengeID, challenge.Nonce, input.EnrollmentPolicyRef, publicKey))
	submission := map[string]any{
		"challenge_id": challenge.ChallengeID, "nonce": challenge.Nonce,
		"proof": proof.Value, "proof_encoding": proof.Encoding,
		"pop_signature_b64url": base64.RawURLEncoding.EncodeToString(pop),
	}
	attempts := input.SubmitAttempts
	if attempts == 0 {
		attempts = 2
	}
	if attempts < 1 || attempts > 5 {
		return nil, errors.New("invalid_enrollment_submit_attempts")
	}
	var status enrollmentStatus
	for attempt := 0; attempt < attempts; attempt++ {
		err = c.doJSON(ctx, base, http.MethodPost, EnrollmentSubmissionPath, submission, "", &status)
		if err == nil || !retryableEnrollmentError(err) || attempt+1 == attempts {
			break
		}
		if !waitEnrollment(ctx, time.Duration(attempt+1)*100*time.Millisecond) {
			return nil, errors.New("enrollment_timeout")
		}
	}
	if err != nil {
		return nil, err
	}
	status = normalizeEnrollmentStatus(status)
	requestID := firstEnrollmentValue(status.RequestID, status.ID)
	if requestID == "" {
		return nil, errors.New("malformed_enrollment_submission")
	}
	// The zero value preserves the CLI's safe default: wait until Control has
	// made an authorization decision and runtime activation has converged.
	waitForActivation := !input.NoWaitForActivation || input.WaitForActivation
	if waitForActivation && !enrollmentTerminal(status) {
		interval := input.PollInterval
		if interval == 0 {
			interval = 2 * time.Second
		}
		status, err = c.poll(ctx, base, requestID, challenge.PollCapability, interval)
		if err != nil {
			return nil, err
		}
	}
	result := enrollmentResultFromStatus(requestID, status)
	if enrollmentFailed(result.Status, result.DecisionStatus, result.RuntimeActivationStatus) {
		return result, &EnrollmentError{Code: result.Status}
	}
	return result, nil
}

// RotationStatus polls a submitted rotation before a caller creates another
// challenge. The resume capability is deliberately not returned in the result.
func (c *EnrollmentClient) RotationStatus(ctx context.Context, controlURL string, resume RotationResume) (*EnrollmentResult, error) {
	if resume.Version != 1 || !exactEnrollmentValue(resume.RequestID) || !exactEnrollmentValue(resume.PollCapability) {
		return nil, errors.New("rotation_resume_invalid")
	}
	base, err := parseEnrollmentURL(controlURL)
	if err != nil {
		return nil, err
	}
	var status enrollmentStatus
	if err := c.doJSON(ctx, base, http.MethodGet, EnrollmentStatusPath+url.PathEscape(resume.RequestID), nil, resume.PollCapability, &status); err != nil {
		return nil, err
	}
	status = normalizeEnrollmentStatus(status)
	if status.RequestID != resume.RequestID {
		return nil, errors.New("rotation_response_request_mismatch")
	}
	return enrollmentResultFromStatus(resume.RequestID, status), nil
}

// Rotate submits one old-key-authorized successor. It never calls Enroll as a
// fallback: missing predecessor material, a pending successor, and a route or
// transient failure must not create another key.
func (c *EnrollmentClient) Rotate(ctx context.Context, input KeyRotationOptions) (*EnrollmentResult, error) {
	if strings.TrimSpace(input.ControlURL) == "" || !exactEnrollmentValue(input.EnrollmentPolicyRef) || !exactEnrollmentValue(input.OldKeyID) {
		return nil, errors.New("invalid_rotation_request")
	}
	if len(input.OldPrivateKey) != ed25519.PrivateKeySize || len(input.NewPrivateKey) != ed25519.PrivateKeySize || input.ProofProvider == nil {
		return nil, errors.New("invalid_rotation_key_or_proof_provider")
	}
	provider := strings.ToLower(strings.TrimSpace(input.Provider))
	if expectedProofEncoding(provider) == "" && provider != "azure_instance_identity" {
		return nil, errors.New("unsupported_enrollment_provider")
	}
	base, err := parseEnrollmentURL(input.ControlURL)
	if err != nil {
		return nil, err
	}
	timeout := input.Timeout
	if timeout == 0 {
		timeout = 5 * time.Minute
	}
	if timeout <= 0 {
		return nil, errors.New("invalid_enrollment_timeout")
	}
	if input.PollInterval < 0 {
		return nil, errors.New("invalid_enrollment_poll_interval")
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	newPublicKey := input.NewPrivateKey.Public().(ed25519.PublicKey)
	challengeRequest := map[string]any{"enrollment_policy_ref": input.EnrollmentPolicyRef, "public_key_b64url": base64.RawURLEncoding.EncodeToString(newPublicKey), "old_key_id": input.OldKeyID}
	if len(input.ClientMetadata) != 0 {
		challengeRequest["client_metadata"] = input.ClientMetadata
	}
	var challenge EnrollmentKeyRotationChallenge
	if err := c.doJSON(ctx, base, http.MethodPost, EnrollmentRotationChallengePath, challengeRequest, "", &challenge); err != nil {
		return nil, err
	}
	if err := validateRotationChallenge(challenge, input.EnrollmentPolicyRef, input.OldKeyID, provider); err != nil {
		return nil, err
	}
	oldPublicKey := input.OldPrivateKey.Public().(ed25519.PublicKey)
	if ClientPublicKeyFingerprint(base64.RawURLEncoding.EncodeToString(oldPublicKey)) != challenge.OldKeyFingerprintSHA256 {
		return nil, errors.New("rotation_old_key_fingerprint_mismatch")
	}
	proof, err := input.ProofProvider(ctx, challenge.EnrollmentChallenge)
	if err != nil {
		return nil, err
	}
	if proof.Encoding != challenge.RequiredProofEncoding || proof.Value == nil {
		return nil, errors.New("enrollment_required_proof_encoding_mismatch")
	}
	proofDigest, err := enrollmentRotationProofDigest(proof)
	if err != nil {
		return nil, err
	}
	issuedAt, err := time.Parse(time.RFC3339Nano, challenge.IssuedAt)
	if err != nil {
		return nil, errors.New("malformed_rotation_challenge")
	}
	expiresAt, err := time.Parse(time.RFC3339Nano, challenge.ExpiresAt)
	if err != nil {
		return nil, errors.New("malformed_rotation_challenge")
	}
	newPublicKeyB64URL := base64.RawURLEncoding.EncodeToString(newPublicKey)
	oldSignature := ed25519.Sign(input.OldPrivateKey, EnrollmentKeyRotationTranscript(challenge, newPublicKeyB64URL, issuedAt, expiresAt, proofDigest))
	pop := ed25519.Sign(input.NewPrivateKey, EnrollmentPoPTranscript(challenge.ChallengeID, challenge.Nonce, input.EnrollmentPolicyRef, newPublicKey))
	submission := map[string]any{
		"challenge_id": challenge.ChallengeID, "nonce": challenge.Nonce, "proof": proof.Value, "proof_encoding": proof.Encoding,
		"pop_signature_b64url": base64.RawURLEncoding.EncodeToString(pop), "old_key_id": input.OldKeyID,
		"old_key_signature_b64url": base64.RawURLEncoding.EncodeToString(oldSignature),
	}
	attempts := input.SubmitAttempts
	if attempts == 0 {
		attempts = 2
	}
	if attempts < 1 || attempts > 5 {
		return nil, errors.New("invalid_enrollment_submit_attempts")
	}
	var status enrollmentStatus
	for attempt := 0; attempt < attempts; attempt++ {
		err = c.doJSON(ctx, base, http.MethodPost, EnrollmentRotationSubmissionPath, submission, "", &status)
		if err == nil || !retryableEnrollmentError(err) || attempt+1 == attempts {
			break
		}
		if !waitEnrollment(ctx, time.Duration(attempt+1)*100*time.Millisecond) {
			return nil, errors.New("enrollment_timeout")
		}
	}
	if err != nil {
		return nil, err
	}
	status = normalizeEnrollmentStatus(status)
	requestID := firstEnrollmentValue(status.RequestID, status.ID)
	if requestID == "" {
		return nil, errors.New("malformed_enrollment_submission")
	}
	if input.OnRotationSubmitted != nil {
		if err := input.OnRotationSubmitted(RotationResume{Version: 1, RequestID: requestID, PollCapability: challenge.PollCapability, ExpiresAt: challenge.ExpiresAt}); err != nil {
			return nil, err
		}
	}
	if !input.NoWaitForActivation || input.WaitForActivation {
		if !enrollmentTerminal(status) {
			interval := input.PollInterval
			if interval == 0 {
				interval = 2 * time.Second
			}
			status, err = c.poll(ctx, base, requestID, challenge.PollCapability, interval)
			if err != nil {
				return nil, err
			}
		}
	}
	result := enrollmentResultFromStatus(requestID, status)
	if result.Status == "active" && (result.KeyID == "" || result.KeyFingerprint != ClientPublicKeyFingerprint(newPublicKeyB64URL) || result.RuntimeActivationStatus != "active" || result.ActivationStatus != "active") {
		return nil, errors.New("rotation_response_key_fingerprint_mismatch")
	}
	if enrollmentFailed(result.Status, result.DecisionStatus, result.RuntimeActivationStatus) {
		return result, &EnrollmentError{Code: result.Status}
	}
	return result, nil
}

func EnrollmentKeyRotationTranscript(challenge EnrollmentKeyRotationChallenge, newPublicKeyB64URL string, issuedAt, expiresAt time.Time, proofDigestSHA256 string) []byte {
	return []byte(strings.Join([]string{
		EnrollmentKeyRotationTranscriptVersion, "POST", EnrollmentRotationSubmissionPath, challenge.ChallengeID, challenge.Nonce,
		challenge.EnrollmentPolicyRef, challenge.SourceRevisionID, challenge.ClientID, challenge.AuthFleetID, challenge.AuthSiteID,
		challenge.TargetDistributionTargetID, challenge.OldKeyID, challenge.OldKeyFingerprintSHA256, newPublicKeyB64URL,
		ClientPublicKeyFingerprint(newPublicKeyB64URL), issuedAt.UTC().Format(time.RFC3339Nano), expiresAt.UTC().Format(time.RFC3339Nano),
		proofDigestSHA256, "",
	}, "\n"))
}

func ClientPublicKeyFingerprint(publicKeyB64URL string) string {
	decoded, err := base64.RawURLEncoding.DecodeString(publicKeyB64URL)
	if err != nil || len(decoded) != ed25519.PublicKeySize {
		return ""
	}
	return sha256Prefixed(decoded)
}

func validRotationSHA256(value string) bool {
	if !strings.HasPrefix(value, "sha256:") || len(strings.TrimPrefix(value, "sha256:")) != 64 {
		return false
	}
	_, err := hex.DecodeString(strings.TrimPrefix(value, "sha256:"))
	return err == nil
}

func sha256Prefixed(value []byte) string {
	sum := sha256.Sum256(value)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func validateRotationChallenge(challenge EnrollmentKeyRotationChallenge, policyRef, oldKeyID, provider string) error {
	if challenge.TranscriptVersion != EnrollmentKeyRotationTranscriptVersion || challenge.OldKeyID != oldKeyID || !validRotationSHA256(challenge.OldKeyFingerprintSHA256) || !exactEnrollmentValue(challenge.TargetDistributionTargetID) || !exactEnrollmentValue(challenge.ClientID) || !exactEnrollmentValue(challenge.AuthFleetID) || !exactEnrollmentValue(challenge.AuthSiteID) || !exactEnrollmentValue(challenge.IssuedAt) {
		return errors.New("malformed_rotation_challenge")
	}
	return validateEnrollmentChallenge(challenge.EnrollmentChallenge, policyRef, provider)
}

func enrollmentRotationProofDigest(proof EnrollmentProof) (string, error) {
	switch proof.Encoding {
	case "jwt_compact":
		value, ok := proof.Value.(string)
		if !ok || value == "" {
			return "", errors.New("invalid_rotation_proof")
		}
		return sha256Prefixed([]byte(value)), nil
	case "aws_iid_base64":
		value, ok := proof.Value.(map[string]string)
		if !ok {
			return "", errors.New("invalid_rotation_proof")
		}
		document, err := base64.RawStdEncoding.DecodeString(value["document_b64"])
		if err != nil {
			return "", errors.New("invalid_rotation_proof")
		}
		signature, err := base64.RawStdEncoding.DecodeString(value["signature_b64"])
		if err != nil || len(document) == 0 || len(signature) == 0 {
			return "", errors.New("invalid_rotation_proof")
		}
		payload := appendLengthPrefixed(document, signature)
		return sha256Prefixed(payload), nil
	case "azure_imds_attested_document_base64":
		value, ok := proof.Value.(map[string]any)
		if !ok {
			return "", errors.New("invalid_rotation_proof")
		}
		encoded, ok := value["pkcs7_b64"].(string)
		if !ok {
			return "", errors.New("invalid_rotation_proof")
		}
		pkcs7, err := base64.RawStdEncoding.DecodeString(encoded)
		if err != nil || len(pkcs7) == 0 {
			return "", errors.New("invalid_rotation_proof")
		}
		return sha256Prefixed(pkcs7), nil
	default:
		return "", errors.New("invalid_rotation_proof")
	}
}

func appendLengthPrefixed(first, second []byte) []byte {
	result := make([]byte, 0, len(first)+len(second)+8)
	for _, value := range [][]byte{first, second} {
		length := len(value)
		result = append(result, byte(length>>24), byte(length>>16), byte(length>>8), byte(length))
		result = append(result, value...)
	}
	return result
}

func EnrollmentPoPTranscript(challengeID, nonce, policyRef string, publicKey ed25519.PublicKey) []byte {
	return []byte(strings.Join([]string{EnrollmentPoPDomain, challengeID, nonce, policyRef, base64.RawURLEncoding.EncodeToString(publicKey), ""}, "\n"))
}

func validateEnrollmentChallenge(challenge EnrollmentChallenge, policyRef, provider string) error {
	for _, value := range []string{challenge.ChallengeID, challenge.Nonce, challenge.EnrollmentPolicyRef, challenge.SourceKind, challenge.SourceRevisionID, challenge.RequiredProofEncoding, challenge.PollCapability} {
		if !exactEnrollmentValue(value) {
			return errors.New("malformed_enrollment_challenge")
		}
	}
	if challenge.EnrollmentPolicyRef != policyRef || challenge.SourceKind != provider {
		return errors.New("enrollment_provider_source_mismatch")
	}
	if provider == "azure_instance_identity" {
		switch challenge.ProofMode {
		case "managed_identity_jwt":
			if challenge.RequiredProofEncoding != "jwt_compact" || !exactEnrollmentValue(challenge.ExpectedAudience) {
				return errors.New("malformed_enrollment_challenge")
			}
		case "imds_attested_document":
			if challenge.RequiredProofEncoding != "azure_imds_attested_document_base64" || challenge.ExpectedAudience != "" {
				return errors.New("malformed_enrollment_challenge")
			}
		default:
			return errors.New("unsupported_azure_proof_mode")
		}
	} else if challenge.ProofMode != "" || challenge.RequiredProofEncoding != expectedProofEncoding(provider) {
		return errors.New("enrollment_required_proof_encoding_mismatch")
	}
	return nil
}

func expectedProofEncoding(provider string) string {
	switch provider {
	case "oidc_jwks", "ci_oidc", "spiffe", "kubernetes_service_account_oidc", "gcp_instance_identity":
		return "jwt_compact"
	case "aws_ec2_iid":
		return "aws_iid_base64"
	default:
		return ""
	}
}

func (c *EnrollmentClient) poll(ctx context.Context, base *url.URL, requestID, capability string, interval time.Duration) (enrollmentStatus, error) {
	for attempt := 0; ; attempt++ {
		var status enrollmentStatus
		err := c.doJSON(ctx, base, http.MethodGet, EnrollmentStatusPath+url.PathEscape(requestID), nil, capability, &status)
		if err == nil {
			status = normalizeEnrollmentStatus(status)
			if enrollmentTerminal(status) {
				return status, nil
			}
			attempt = 0
		} else {
			var apiErr *EnrollmentError
			if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusTooManyRequests {
				return enrollmentStatus{}, err
			}
		}
		delay := interval
		for i := 0; i < attempt && delay < 30*time.Second; i++ {
			delay *= 2
		}
		if delay > 30*time.Second {
			delay = 30 * time.Second
		}
		var apiErr *EnrollmentError
		if errors.As(err, &apiErr) && apiErr.RetryAfter > delay {
			delay = apiErr.RetryAfter
		}
		if !waitEnrollment(ctx, delay) {
			return normalizeEnrollmentStatus(enrollmentStatus{RequestID: requestID, Status: "pending", RuntimeActivationStatus: "pending"}), nil
		}
	}
}

func (c *EnrollmentClient) doJSON(ctx context.Context, base *url.URL, method, path string, input any, capability string, output any) error {
	endpoint := *base
	endpoint.Path = strings.TrimRight(endpoint.Path, "/") + path
	var body io.Reader
	if input != nil {
		raw, err := json.Marshal(input)
		if err != nil {
			return errors.New("enrollment_request_encode_failed")
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint.String(), body)
	if err != nil {
		return errors.New("invalid_control_url")
	}
	req.Header.Set("Accept", "application/json")
	if input != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if capability != "" {
		req.Header.Set("Authorization", "Bearer "+capability)
	}
	client := c.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	} else {
		clone := *client
		client = &clone
	}
	client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }
	response, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return &EnrollmentError{Code: "enrollment_timeout"}
		}
		return &EnrollmentError{Code: "control_unavailable"}
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, MaxEnrollmentResponse+1))
	if err != nil || len(raw) > MaxEnrollmentResponse {
		return errors.New("control_response_invalid")
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		if response.StatusCode == http.StatusTooManyRequests {
			return &EnrollmentError{Code: "enrollment_status_poll_throttled", StatusCode: response.StatusCode, RetryAfter: parseRetryAfter(response.Header.Get("Retry-After"))}
		}
		if response.StatusCode >= 500 {
			return &EnrollmentError{Code: "control_transient_failure", StatusCode: response.StatusCode}
		}
		return &EnrollmentError{Code: safeRemoteEnrollmentError(raw), StatusCode: response.StatusCode}
	}
	if output != nil && len(raw) != 0 {
		if err := json.Unmarshal(raw, output); err != nil {
			return errors.New("control_response_invalid")
		}
	}
	return nil
}

func parseEnrollmentURL(raw string) (*url.URL, error) {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Scheme == "" || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.Opaque != "" {
		return nil, errors.New("invalid_control_url")
	}
	if parsed.Scheme != "https" {
		return nil, errors.New("invalid_control_url")
	}
	return parsed, nil
}

func normalizeEnrollmentStatus(status enrollmentStatus) enrollmentStatus {
	status.Status = strings.ToLower(strings.TrimSpace(firstEnrollmentValue(status.Status, status.State)))
	status.DecisionStatus = strings.ToLower(strings.TrimSpace(status.DecisionStatus))
	status.RuntimeActivationStatus = strings.ToLower(strings.TrimSpace(firstEnrollmentValue(status.RuntimeActivationStatus, status.ActivationStatus)))
	if status.RuntimeActivationStatus == "active" {
		status.Status = "active"
	} else if status.RuntimeActivationStatus == "awaiting_manual_distribution" {
		status.Status = "awaiting_manual_distribution"
	} else if status.Status == "" {
		status.Status = firstEnrollmentValue(status.DecisionStatus, "pending")
	}
	return status
}

func enrollmentTerminal(status enrollmentStatus) bool {
	if status.RuntimeActivationStatus == "active" || status.RuntimeActivationStatus == "awaiting_manual_distribution" || status.RuntimeActivationStatus == "failed" {
		return true
	}
	switch status.Status {
	case "active", "awaiting_manual_distribution", "failed", "denied", "rejected", "expired", "cancelled":
		return true
	}
	return status.DecisionStatus == "rejected"
}

func enrollmentFailed(status, decision, activation string) bool {
	for _, value := range []string{status, decision, activation} {
		switch strings.ToLower(strings.TrimSpace(value)) {
		case "failed", "denied", "rejected", "expired", "cancelled":
			return true
		}
	}
	return false
}

func enrollmentResultFromStatus(requestID string, status enrollmentStatus) *EnrollmentResult {
	status = normalizeEnrollmentStatus(status)
	return &EnrollmentResult{RequestID: requestID, Status: status.Status, DecisionStatus: status.DecisionStatus, RuntimeActivationStatus: status.RuntimeActivationStatus, ActivationStatus: status.ActivationStatus, KeyID: status.CreatedKeyID, KeyFingerprint: status.KeyFingerprint, ExpiresAt: status.KeyExpiresAt, TargetConfigurationVersion: status.TargetConfigurationVersion}
}

func retryableEnrollmentError(err error) bool {
	var apiErr *EnrollmentError
	return errors.As(err, &apiErr) && (apiErr.Code == "control_unavailable" || apiErr.Code == "control_transient_failure")
}

func safeRemoteEnrollmentError(raw []byte) string {
	var decoded struct {
		Error string `json:"error"`
		Code  string `json:"code"`
	}
	if json.Unmarshal(raw, &decoded) == nil {
		for _, value := range []string{decoded.Code, decoded.Error} {
			value = strings.TrimSpace(value)
			if len(value) > 0 && len(value) <= 96 {
				valid := true
				for _, r := range value {
					if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_' || r == '-') {
						valid = false
						break
					}
				}
				if valid {
					return value
				}
			}
		}
	}
	return "control_enrollment_failed"
}

func parseRetryAfter(value string) time.Duration {
	if seconds, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64); err == nil && seconds > 0 {
		if seconds > 86400 {
			seconds = 86400
		}
		return time.Duration(seconds) * time.Second
	}
	if when, err := http.ParseTime(value); err == nil && when.After(time.Now()) {
		return time.Until(when)
	}
	return 0
}

func exactEnrollmentValue(value string) bool { return value != "" && value == strings.TrimSpace(value) }
func firstEnrollmentValue(values ...string) string {
	for _, value := range values {
		if value = strings.TrimSpace(value); value != "" {
			return value
		}
	}
	return ""
}
func waitEnrollment(ctx context.Context, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
