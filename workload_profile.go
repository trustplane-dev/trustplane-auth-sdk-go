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
	"sync"
	"time"
)

const (
	// WorkloadProfileChallengePath is the unauthenticated, proof-of-possession
	// challenge endpoint. It deliberately accepts no Control credential.
	WorkloadProfileChallengePath = "/v1/public/workload-profiles/challenges"
	// WorkloadProfileResolvePath is bound into every workload-profile PoP.
	WorkloadProfileResolvePath = "/v1/public/workload-profiles/resolve"
	// WorkloadProfileTranscriptVersion identifies the challenge/response
	// transcript format and is also the v1 signature domain separator.
	WorkloadProfileTranscriptVersion = "trustplane-workload-profile-resolution-pop-v1"
	// WorkloadProfilePoPDomain is the versioned, workload-profile-specific
	// domain separator. It must not be shared with enrollment PoP.
	WorkloadProfilePoPDomain = WorkloadProfileTranscriptVersion
	// MaxWorkloadProfileProfiles is the frozen v1 response bound. Control
	// reports unavailable rather than returning a partial profile set.
	MaxWorkloadProfileProfiles = 128
	// WorkloadProfilePendingRetryAfter is the frozen, bounded pending interval.
	WorkloadProfilePendingRetryAfter = 15 * time.Second
	// WorkloadSigningProfileVersion is the only profile representation returned
	// by the workload-profile public resolver.
	WorkloadSigningProfileVersion = "workload-signing-profile-v1"
	MaxWorkloadProfileResponse    = 1 << 20
)

// WorkloadProfileChallenge is server-issued, short-lived, and single-use. It
// intentionally contains neither a Control credential nor policy metadata.
type WorkloadProfileChallenge struct {
	TranscriptVersion string `json:"transcript_version"`
	ChallengeID       string `json:"challenge_id"`
	Nonce             string `json:"nonce"`
	IssuedAtUnix      int64  `json:"issued_at_unix"`
	ExpiresAtUnix     int64  `json:"expires_at_unix"`
}

// WorkloadProfileOptions supplies the only caller-controlled resolution
// inputs. The SDK never submits tenant, client, grant, route, target, or
// profile-selection information to Control.
type WorkloadProfileOptions struct {
	ControlURL          string
	EnrollmentPolicyRef string
	KeyID               string
	PrivateKey          ed25519.PrivateKey
}

// WorkloadSigningProfile is the bounded, public signing material returned for
// one active route. It has no private key, proof material, Control token, or
// private upstream URL.
type WorkloadSigningProfile struct {
	ProfileID                              string    `json:"profile_id"`
	ProfileVersion                         string    `json:"profile_version"`
	AuthBaseURL                            string    `json:"auth_base_url"`
	KeyID                                  string    `json:"key_id"`
	Kid                                    string    `json:"kid"`
	Subject                                string    `json:"subject"`
	Issuer                                 string    `json:"issuer"`
	TrustDomain                            string    `json:"trust_domain"`
	Audience                               string    `json:"audience"`
	CanonicalRouteID                       string    `json:"canonical_route_id"`
	Method                                 string    `json:"method"`
	RouteMatchType                         string    `json:"route_match_type"`
	RoutePath                              string    `json:"route_path"`
	AcknowledgedTargetConfigurationVersion uint64    `json:"acknowledged_target_configuration_version"`
	ExpiresAt                              time.Time `json:"-"`
	RefreshAt                              time.Time `json:"-"`
}

// SigningProfile adapts this public workload profile to the existing
// ProtectedClient without altering legacy key-grant profile behavior.
func (p WorkloadSigningProfile) SigningProfile() SigningProfile {
	// The passport is signed under the resolve-issued signing kid (ta-g1-*),
	// which the adapter resolves against trust material. It is distinct from
	// key_id (ta-key-*), the Control-side handle. Fall back to key_id only for
	// older Control revisions that predate signing_kid.
	signingKid := p.Kid
	if signingKid == "" {
		signingKid = p.KeyID
	}
	return SigningProfile{
		State:                      "active",
		KeyExpiresAt:               p.ExpiresAt.UTC().Format(time.RFC3339),
		RequestBaseURL:             p.AuthBaseURL,
		KeyID:                      signingKid,
		Subject:                    p.Subject,
		TrustDomain:                p.TrustDomain,
		Issuer:                     p.Issuer,
		CanonicalRouteID:           p.CanonicalRouteID,
		RouteID:                    p.CanonicalRouteID,
		RouteMatchType:             p.RouteMatchType,
		RoutePath:                  p.RoutePath,
		Method:                     p.Method,
		Audience:                   p.Audience,
		TargetConfigurationVersion: p.AcknowledgedTargetConfigurationVersion,
	}
}

// Validate verifies that a profile is complete enough for local route
// selection and ProtectedClient signing. Server-only or private coordinates
// are not accepted as a public Auth base URL.
func (p WorkloadSigningProfile) Validate(now time.Time) error {
	for name, value := range map[string]string{
		"profile_id": p.ProfileID, "profile_version": p.ProfileVersion,
		"auth_base_url": p.AuthBaseURL, "key_id": p.KeyID,
		"subject": p.Subject, "issuer": p.Issuer, "trust_domain": p.TrustDomain,
		"audience": p.Audience, "canonical_route_id": p.CanonicalRouteID,
		"method": p.Method, "route_match_type": p.RouteMatchType,
		"route_path": p.RoutePath,
	} {
		if !exactWorkloadProfileValue(value) {
			return errors.New("workload_profile_missing_" + name)
		}
	}
	if p.ProfileVersion != WorkloadSigningProfileVersion {
		return errors.New("unsupported_workload_profile_version")
	}
	if p.Method != strings.ToUpper(p.Method) {
		return errors.New("invalid_workload_profile_method")
	}
	if p.RouteMatchType != "Exact" && p.RouteMatchType != "PathPrefix" {
		return errors.New("invalid_workload_profile_route_match_type")
	}
	if !strings.HasPrefix(p.RoutePath, "/") || strings.ContainsAny(p.RoutePath, "\r\n") {
		return errors.New("invalid_workload_profile_route_path")
	}
	if p.AcknowledgedTargetConfigurationVersion == 0 {
		return errors.New("invalid_workload_profile_target_configuration")
	}
	if p.ExpiresAt.IsZero() || !p.ExpiresAt.After(now) {
		return errors.New("expired_workload_profile")
	}
	if p.RefreshAt.IsZero() || !p.RefreshAt.After(now) || p.RefreshAt.After(p.ExpiresAt) {
		return errors.New("invalid_workload_profile_refresh")
	}
	parsed, err := url.Parse(p.AuthBaseURL)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.Opaque != "" || (parsed.Path != "" && parsed.Path != "/") {
		return errors.New("invalid_workload_profile_auth_base_url")
	}
	return p.SigningProfile().ValidateActive()
}

// WorkloadProfileResult is safe to log. The policy reference, private key,
// challenge nonce, signature, and any Control capability are deliberately not
// retained in the result.
type WorkloadProfileResult struct {
	State                   string
	PolicyFingerprintSHA256 string
	KeyID                   string
	KeyExpiresAt            time.Time
	RefreshAt               time.Time
	RetryAfter              time.Duration
	Profiles                []WorkloadSigningProfile
}

// SelectProfile locally selects exactly one profile for a concrete request.
// A route outside policy and ambiguous overlapping profiles both fail closed.
func (r WorkloadProfileResult) SelectProfile(method, pathAndQuery string) (WorkloadSigningProfile, error) {
	return SelectWorkloadProfile(r.Profiles, method, pathAndQuery)
}

// Select returns the selected profile in the existing ProtectedClient shape.
func (r WorkloadProfileResult) Select(method, pathAndQuery string) (SigningProfile, error) {
	profile, err := r.SelectProfile(method, pathAndQuery)
	if err != nil {
		return SigningProfile{}, err
	}
	return profile.SigningProfile(), nil
}

// SelectWorkloadProfile performs local method/concrete-path selection without
// any caller-selected grant or Control lookup.
func SelectWorkloadProfile(profiles []WorkloadSigningProfile, method, pathAndQuery string) (WorkloadSigningProfile, error) {
	method = strings.ToUpper(strings.TrimSpace(method))
	if method == "" {
		return WorkloadSigningProfile{}, errors.New("workload_profile_method_required")
	}
	parsed, err := url.Parse(pathAndQuery)
	if err != nil || parsed.IsAbs() || parsed.Host != "" || parsed.Fragment != "" || parsed.Opaque != "" {
		return WorkloadSigningProfile{}, errors.New("invalid_workload_profile_request_path")
	}
	if err := validateConcreteRequestPath(parsed.Path, parsed.EscapedPath()); err != nil {
		return WorkloadSigningProfile{}, err
	}
	var selected *WorkloadSigningProfile
	for index := range profiles {
		profile := &profiles[index]
		if strings.EqualFold(profile.Method, method) && (profile.SigningProfile().Matches(method, parsed.Path) || profile.SigningProfile().Matches(method, parsed.EscapedPath())) {
			if selected != nil {
				return WorkloadSigningProfile{}, errors.New("ambiguous_workload_profile_match")
			}
			selected = profile
		}
	}
	if selected == nil {
		return WorkloadSigningProfile{}, errors.New("workload_profile_not_found")
	}
	return *selected, nil
}

// WorkloadProfileError is intentionally sanitized. Generic public errors do
// not expose whether a policy, key, or challenge exists.
type WorkloadProfileError struct {
	Code       string
	StatusCode int
	RetryAfter time.Duration
}

func (e *WorkloadProfileError) Error() string { return e.Code }

// WorkloadProfileClient implements the public, server-challenge-based
// workload-profile protocol. Its cache is in-memory, concurrency-safe, and
// bounded by the earliest key, profile, or server refresh boundary.
type WorkloadProfileClient struct {
	HTTPClient *http.Client
	Now        func() time.Time

	mu    sync.Mutex
	cache map[workloadProfileCacheKey]workloadProfileCacheEntry
}

type workloadProfileCacheKey struct {
	controlURL string
	policyRef  string
	keyID      string
}

type workloadProfileCacheEntry struct {
	result    WorkloadProfileResult
	expiresAt time.Time
}

type workloadProfileResolveResponse struct {
	State                   string                           `json:"state"`
	PolicyFingerprintSHA256 string                           `json:"policy_fingerprint_sha256"`
	KeyID                   string                           `json:"key_id"`
	SigningKid              string                           `json:"signing_kid"`
	KeyExpiresAtUnix        int64                            `json:"key_expires_at_unix"`
	RefreshAtUnix           int64                            `json:"refresh_at_unix"`
	RetryAfterSeconds       int64                            `json:"retry_after_seconds,omitempty"`
	Profiles                []workloadProfileResponseProfile `json:"profiles"`
}

type workloadProfileResponseProfile struct {
	ProfileID                              string `json:"profile_id"`
	ProfileVersion                         string `json:"profile_version"`
	AuthBaseURL                            string `json:"auth_base_url"`
	KeyID                                  string `json:"key_id"`
	Kid                                    string `json:"kid"`
	Subject                                string `json:"subject"`
	Issuer                                 string `json:"issuer"`
	TrustDomain                            string `json:"trust_domain"`
	Audience                               string `json:"audience"`
	CanonicalRouteID                       string `json:"canonical_route_id"`
	Method                                 string `json:"method"`
	RouteMatchType                         string `json:"route_match_type"`
	RoutePath                              string `json:"route_path"`
	AcknowledgedTargetConfigurationVersion uint64 `json:"acknowledged_target_configuration_version"`
	ExpiresAtUnix                          int64  `json:"expires_at_unix"`
	RefreshAtUnix                          int64  `json:"refresh_at_unix"`
}

// CreateChallenge creates a fresh server-issued resolver challenge. It does
// not send an operator token or disclose a local private key.
func (c *WorkloadProfileClient) CreateChallenge(ctx context.Context, controlURL, policyRef, keyID string) (WorkloadProfileChallenge, error) {
	if err := validateWorkloadProfileReference(policyRef, keyID); err != nil {
		return WorkloadProfileChallenge{}, err
	}
	base, err := parseEnrollmentURL(controlURL)
	if err != nil {
		return WorkloadProfileChallenge{}, err
	}
	var challenge WorkloadProfileChallenge
	if _, err := c.doJSON(ctx, base, http.MethodPost, WorkloadProfileChallengePath, map[string]string{
		"enrollment_policy_ref": policyRef,
		"key_id":                keyID,
	}, &challenge); err != nil {
		return WorkloadProfileChallenge{}, err
	}
	if err := validateWorkloadProfileChallenge(challenge, c.now()); err != nil {
		return WorkloadProfileChallenge{}, err
	}
	return challenge, nil
}

// Resolve creates and consumes a challenge unless a still-valid active result
// is already cached. It never retries a consumed challenge or auto-enrolls.
func (c *WorkloadProfileClient) Resolve(ctx context.Context, input WorkloadProfileOptions) (*WorkloadProfileResult, error) {
	if err := validateWorkloadProfileOptions(input); err != nil {
		return nil, err
	}
	base, err := parseEnrollmentURL(input.ControlURL)
	if err != nil {
		return nil, err
	}
	cacheKey := workloadProfileCacheKey{controlURL: strings.TrimRight(base.String(), "/"), policyRef: input.EnrollmentPolicyRef, keyID: input.KeyID}
	if cached, ok := c.cached(cacheKey); ok {
		return &cached, nil
	}
	challenge, err := c.CreateChallenge(ctx, input.ControlURL, input.EnrollmentPolicyRef, input.KeyID)
	if err != nil {
		return nil, err
	}
	return c.ResolveChallenge(ctx, input, challenge)
}

// ResolveChallenge consumes exactly the supplied server challenge by signing
// the frozen UTF-8 transcript with the local Ed25519 key.
func (c *WorkloadProfileClient) ResolveChallenge(ctx context.Context, input WorkloadProfileOptions, challenge WorkloadProfileChallenge) (*WorkloadProfileResult, error) {
	if err := validateWorkloadProfileOptions(input); err != nil {
		return nil, err
	}
	if err := validateWorkloadProfileChallenge(challenge, c.now()); err != nil {
		return nil, err
	}
	base, err := parseEnrollmentURL(input.ControlURL)
	if err != nil {
		return nil, err
	}
	signature := ed25519.Sign(input.PrivateKey, WorkloadProfilePoPTranscript(challenge, input.EnrollmentPolicyRef, input.KeyID))
	request := map[string]any{
		"enrollment_policy_ref": input.EnrollmentPolicyRef,
		"key_id":                input.KeyID,
		"challenge_id":          challenge.ChallengeID,
		"nonce":                 challenge.Nonce,
		"issued_at_unix":        challenge.IssuedAtUnix,
		"expires_at_unix":       challenge.ExpiresAtUnix,
		"pop_signature_b64url":  base64.RawURLEncoding.EncodeToString(signature),
	}
	var response workloadProfileResolveResponse
	headers, err := c.doJSON(ctx, base, http.MethodPost, WorkloadProfileResolvePath, request, &response)
	if err != nil {
		return nil, err
	}
	if !cacheControlNoStore(headers.Get("Cache-Control")) {
		return nil, errors.New("workload_profile_response_missing_no_store")
	}
	result, err := validateWorkloadProfileResponse(response, input.EnrollmentPolicyRef, input.KeyID, c.now())
	if err != nil {
		return nil, err
	}
	if result.State == "pending" && strings.TrimSpace(headers.Get("Retry-After")) != strconv.FormatInt(response.RetryAfterSeconds, 10) {
		return nil, errors.New("invalid_workload_profile_response")
	}
	if result.State == "active" {
		cacheKey := workloadProfileCacheKey{controlURL: strings.TrimRight(base.String(), "/"), policyRef: input.EnrollmentPolicyRef, keyID: input.KeyID}
		c.store(cacheKey, result)
	}
	return &result, nil
}

// WorkloadProfilePolicyFingerprint returns the exact prefixed SHA-256 value
// used in the frozen transcript and resolver response binding.
func WorkloadProfilePolicyFingerprint(policyRef string) string {
	sum := sha256.Sum256([]byte(policyRef))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// WorkloadProfilePoPTranscript returns the exact UTF-8 signing bytes from the
// frozen v1 contract. Do not JSON-serialize or otherwise canonicalize it.
func WorkloadProfilePoPTranscript(challenge WorkloadProfileChallenge, policyRef, keyID string) []byte {
	return []byte(strings.Join([]string{
		WorkloadProfilePoPDomain,
		http.MethodPost,
		WorkloadProfileResolvePath,
		challenge.ChallengeID,
		challenge.Nonce,
		strconv.FormatInt(challenge.IssuedAtUnix, 10),
		strconv.FormatInt(challenge.ExpiresAtUnix, 10),
		WorkloadProfilePolicyFingerprint(policyRef),
		keyID,
		"",
	}, "\n"))
}

func (c *WorkloadProfileClient) doJSON(ctx context.Context, base *url.URL, method, path string, input, output any) (http.Header, error) {
	var body io.Reader
	if input != nil {
		raw, err := json.Marshal(input)
		if err != nil {
			return nil, errors.New("workload_profile_request_encode_failed")
		}
		body = bytes.NewReader(raw)
	}
	endpoint := *base
	endpoint.Path = strings.TrimRight(endpoint.Path, "/") + path
	req, err := http.NewRequestWithContext(ctx, method, endpoint.String(), body)
	if err != nil {
		return nil, errors.New("invalid_control_url")
	}
	req.Header.Set("Accept", "application/json")
	if input != nil {
		req.Header.Set("Content-Type", "application/json")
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
			return nil, &WorkloadProfileError{Code: "workload_profile_timeout"}
		}
		return nil, &WorkloadProfileError{Code: "control_unavailable"}
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, MaxWorkloadProfileResponse+1))
	if err != nil || len(raw) > MaxWorkloadProfileResponse {
		return nil, errors.New("workload_profile_response_invalid")
	}
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		if response.StatusCode == http.StatusTooManyRequests {
			return nil, &WorkloadProfileError{Code: "workload_profile_throttled", StatusCode: response.StatusCode, RetryAfter: parseRetryAfter(response.Header.Get("Retry-After"))}
		}
		if response.StatusCode >= http.StatusInternalServerError {
			return nil, &WorkloadProfileError{Code: "control_transient_failure", StatusCode: response.StatusCode}
		}
		return nil, &WorkloadProfileError{Code: "workload_profile_resolution_failed", StatusCode: response.StatusCode}
	}
	if output != nil {
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(output); err != nil {
			return nil, errors.New("workload_profile_response_invalid")
		}
		if decoder.Decode(&struct{}{}) != io.EOF {
			return nil, errors.New("workload_profile_response_invalid")
		}
	}
	return response.Header.Clone(), nil
}

func validateWorkloadProfileOptions(input WorkloadProfileOptions) error {
	if err := validateWorkloadProfileReference(input.EnrollmentPolicyRef, input.KeyID); err != nil {
		return err
	}
	if len(input.PrivateKey) != ed25519.PrivateKeySize {
		return errors.New("invalid_private_key_size")
	}
	return nil
}

func validateWorkloadProfileReference(policyRef, keyID string) error {
	if !exactWorkloadProfileValue(policyRef) || !exactWorkloadProfileValue(keyID) {
		return errors.New("workload_profile_policy_and_key_required")
	}
	return nil
}

func validateWorkloadProfileChallenge(challenge WorkloadProfileChallenge, now time.Time) error {
	if challenge.TranscriptVersion != WorkloadProfileTranscriptVersion || !exactWorkloadProfileValue(challenge.ChallengeID) || !exactWorkloadProfileValue(challenge.Nonce) || challenge.IssuedAtUnix <= 0 || challenge.ExpiresAtUnix <= challenge.IssuedAtUnix || !time.Unix(challenge.ExpiresAtUnix, 0).After(now) {
		return errors.New("malformed_workload_profile_challenge")
	}
	return nil
}

func validateWorkloadProfileResponse(response workloadProfileResolveResponse, policyRef, keyID string, now time.Time) (WorkloadProfileResult, error) {
	if !exactWorkloadProfileValue(response.PolicyFingerprintSHA256) || response.PolicyFingerprintSHA256 != WorkloadProfilePolicyFingerprint(policyRef) || !exactWorkloadProfileValue(response.KeyID) || response.KeyID != keyID || response.KeyExpiresAtUnix <= 0 || response.RefreshAtUnix <= 0 || response.RefreshAtUnix > response.KeyExpiresAtUnix || response.Profiles == nil || len(response.Profiles) > MaxWorkloadProfileProfiles {
		return WorkloadProfileResult{}, errors.New("invalid_workload_profile_response")
	}
	keyExpiry := time.Unix(response.KeyExpiresAtUnix, 0).UTC()
	refreshAt := time.Unix(response.RefreshAtUnix, 0).UTC()
	result := WorkloadProfileResult{State: response.State, PolicyFingerprintSHA256: response.PolicyFingerprintSHA256, KeyID: response.KeyID, KeyExpiresAt: keyExpiry, RefreshAt: refreshAt, Profiles: make([]WorkloadSigningProfile, 0, len(response.Profiles))}
	switch response.State {
	case "active":
		if len(response.Profiles) == 0 || response.RetryAfterSeconds != 0 || !keyExpiry.After(now) || !refreshAt.After(now) {
			return WorkloadProfileResult{}, errors.New("invalid_workload_profile_response")
		}
	case "pending":
		if len(response.Profiles) != 0 || !keyExpiry.After(now) || !refreshAt.After(now) || time.Duration(response.RetryAfterSeconds)*time.Second != WorkloadProfilePendingRetryAfter {
			return WorkloadProfileResult{}, errors.New("invalid_workload_profile_response")
		}
		result.RetryAfter = time.Duration(response.RetryAfterSeconds) * time.Second
	case "inactive_key", "unavailable":
		if len(response.Profiles) != 0 || response.RetryAfterSeconds != 0 {
			return WorkloadProfileResult{}, errors.New("invalid_workload_profile_response")
		}
	default:
		return WorkloadProfileResult{}, errors.New("invalid_workload_profile_response")
	}
	seenProfileIDs := make(map[string]struct{}, len(response.Profiles))
	previousCanonicalRouteID, previousProfileID := "", ""
	for _, rawProfile := range response.Profiles {
		profile := WorkloadSigningProfile{
			ProfileID: rawProfile.ProfileID, ProfileVersion: rawProfile.ProfileVersion, AuthBaseURL: rawProfile.AuthBaseURL,
			KeyID: rawProfile.KeyID, Kid: rawProfile.Kid, Subject: rawProfile.Subject, Issuer: rawProfile.Issuer, TrustDomain: rawProfile.TrustDomain,
			Audience: rawProfile.Audience, CanonicalRouteID: rawProfile.CanonicalRouteID, Method: rawProfile.Method,
			RouteMatchType: rawProfile.RouteMatchType, RoutePath: rawProfile.RoutePath,
			AcknowledgedTargetConfigurationVersion: rawProfile.AcknowledgedTargetConfigurationVersion,
			ExpiresAt:                              time.Unix(rawProfile.ExpiresAtUnix, 0).UTC(), RefreshAt: time.Unix(rawProfile.RefreshAtUnix, 0).UTC(),
		}
		if profile.KeyID != keyID || profile.ExpiresAt.After(keyExpiry) || profile.RefreshAt.After(profile.ExpiresAt) {
			return WorkloadProfileResult{}, errors.New("invalid_workload_profile_response")
		}
		if err := profile.Validate(now); err != nil {
			return WorkloadProfileResult{}, err
		}
		if _, found := seenProfileIDs[profile.ProfileID]; found || (previousCanonicalRouteID != "" && (profile.CanonicalRouteID < previousCanonicalRouteID || (profile.CanonicalRouteID == previousCanonicalRouteID && profile.ProfileID <= previousProfileID))) {
			return WorkloadProfileResult{}, errors.New("invalid_workload_profile_response")
		}
		seenProfileIDs[profile.ProfileID] = struct{}{}
		previousCanonicalRouteID, previousProfileID = profile.CanonicalRouteID, profile.ProfileID
		result.Profiles = append(result.Profiles, profile)
	}
	return result, nil
}

func exactWorkloadProfileValue(value string) bool {
	return value != "" && value == strings.TrimSpace(value) && !strings.ContainsAny(value, "\r\n\x00")
}

func cacheControlNoStore(value string) bool {
	for _, directive := range strings.Split(value, ",") {
		if strings.EqualFold(strings.TrimSpace(directive), "no-store") {
			return true
		}
	}
	return false
}

func (c *WorkloadProfileClient) now() time.Time {
	if c.Now != nil {
		return c.Now().UTC()
	}
	return time.Now().UTC()
}

func (c *WorkloadProfileClient) cached(key workloadProfileCacheKey) (WorkloadProfileResult, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.cache[key]
	if !ok || !entry.expiresAt.After(c.now()) {
		if ok {
			delete(c.cache, key)
		}
		return WorkloadProfileResult{}, false
	}
	return cloneWorkloadProfileResult(entry.result), true
}

func (c *WorkloadProfileClient) store(key workloadProfileCacheKey, result WorkloadProfileResult) {
	expiresAt := result.KeyExpiresAt
	if result.RefreshAt.Before(expiresAt) {
		expiresAt = result.RefreshAt
	}
	for _, profile := range result.Profiles {
		if profile.ExpiresAt.Before(expiresAt) {
			expiresAt = profile.ExpiresAt
		}
		if profile.RefreshAt.Before(expiresAt) {
			expiresAt = profile.RefreshAt
		}
	}
	if !expiresAt.After(c.now()) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cache == nil {
		c.cache = make(map[workloadProfileCacheKey]workloadProfileCacheEntry)
	}
	c.cache[key] = workloadProfileCacheEntry{result: cloneWorkloadProfileResult(result), expiresAt: expiresAt}
}

func cloneWorkloadProfileResult(result WorkloadProfileResult) WorkloadProfileResult {
	result.Profiles = append([]WorkloadSigningProfile(nil), result.Profiles...)
	return result
}
