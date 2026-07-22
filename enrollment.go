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
	EnrollmentChallengePath  = "/v1/public/enrollment/challenges"
	EnrollmentSubmissionPath = "/v1/public/enrollment/submissions"
	EnrollmentStatusPath     = "/v1/public/enrollment/status/"
	EnrollmentPoPDomain      = "trustplane-enrollment-pop-v1"
	MaxEnrollmentResponse    = 1 << 20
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
	result := enrollmentResultFromStatus(requestID, status, publicKey)
	if enrollmentFailed(result.Status, result.DecisionStatus, result.RuntimeActivationStatus) {
		return result, &EnrollmentError{Code: result.Status}
	}
	return result, nil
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

func enrollmentResultFromStatus(requestID string, status enrollmentStatus, publicKey ed25519.PublicKey) *EnrollmentResult {
	status = normalizeEnrollmentStatus(status)
	fingerprint := status.KeyFingerprint
	if fingerprint == "" {
		sum := sha256.Sum256(publicKey)
		fingerprint = "sha256:" + hex.EncodeToString(sum[:])
	}
	return &EnrollmentResult{RequestID: requestID, Status: status.Status, DecisionStatus: status.DecisionStatus, RuntimeActivationStatus: status.RuntimeActivationStatus, KeyID: status.CreatedKeyID, KeyFingerprint: fingerprint, ExpiresAt: status.KeyExpiresAt, TargetConfigurationVersion: status.TargetConfigurationVersion}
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
