package trustplane

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestWorkloadProfilePoPTranscriptMatchesGoldenFixture(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "workload-profile-resolution-v1", "golden-transcript.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		TranscriptVersion       string `json:"transcript_version"`
		Method                  string `json:"method"`
		Path                    string `json:"path"`
		ChallengeID             string `json:"challenge_id"`
		Nonce                   string `json:"nonce"`
		IssuedAtUnix            int64  `json:"issued_at_unix"`
		ExpiresAtUnix           int64  `json:"expires_at_unix"`
		PolicyRef               string `json:"policy_ref"`
		PolicyFingerprintSHA256 string `json:"policy_fingerprint_sha256"`
		KeyID                   string `json:"key_id"`
		PublicKeyB64URL         string `json:"public_key_b64url"`
		TranscriptB64URL        string `json:"transcript_b64url"`
		SignatureB64URL         string `json:"signature_b64url"`
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	challenge := WorkloadProfileChallenge{TranscriptVersion: fixture.TranscriptVersion, ChallengeID: fixture.ChallengeID, Nonce: fixture.Nonce, IssuedAtUnix: fixture.IssuedAtUnix, ExpiresAtUnix: fixture.ExpiresAtUnix}
	transcript := WorkloadProfilePoPTranscript(challenge, fixture.PolicyRef, fixture.KeyID)
	expected, err := base64.RawURLEncoding.DecodeString(fixture.TranscriptB64URL)
	if err != nil {
		t.Fatal(err)
	}
	if string(transcript) != string(expected) {
		t.Fatalf("transcript=%q want %q", transcript, expected)
	}
	if got := WorkloadProfilePolicyFingerprint(fixture.PolicyRef); got != fixture.PolicyFingerprintSHA256 {
		t.Fatalf("policy fingerprint=%q want %q", got, fixture.PolicyFingerprintSHA256)
	}
	publicKey, err := base64.RawURLEncoding.DecodeString(fixture.PublicKeyB64URL)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := base64.RawURLEncoding.DecodeString(fixture.SignatureB64URL)
	if err != nil {
		t.Fatal(err)
	}
	if fixture.Method != http.MethodPost || fixture.Path != WorkloadProfileResolvePath || !ed25519.Verify(ed25519.PublicKey(publicKey), transcript, signature) {
		t.Fatal("golden transcript/signature did not verify")
	}
}

func TestWorkloadProfileClientResolvesCachesAndSelectsLocally(t *testing.T) {
	privateKey := testPrivateKey()
	publicKey := privateKey.Public().(ed25519.PublicKey)
	const policy = "policy://workloads/customers"
	const keyID = "ta-key-customers"
	now := time.Unix(1_760_000_000, 0).UTC()
	challengeCalls, resolveCalls := 0, 0
	httpClient := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if got := r.Header.Get("Authorization"); got != "" {
			t.Fatalf("public workload profile request sent authorization=%q", got)
		}
		switch r.URL.Path {
		case WorkloadProfileChallengePath:
			challengeCalls++
			var request map[string]string
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				t.Fatal(err)
			}
			if len(request) != 2 || request["enrollment_policy_ref"] != policy || request["key_id"] != keyID {
				t.Fatalf("challenge request=%#v", request)
			}
			return workloadProfileHTTPResponse(http.StatusCreated, `{"transcript_version":"trustplane-workload-profile-resolution-pop-v1","challenge_id":"wpr-challenge-1","nonce":"nonce-1","issued_at_unix":1760000000,"expires_at_unix":1760000120}`, "no-store"), nil
		case WorkloadProfileResolvePath:
			resolveCalls++
			var request struct {
				PolicyRef       string `json:"enrollment_policy_ref"`
				KeyID           string `json:"key_id"`
				ChallengeID     string `json:"challenge_id"`
				Nonce           string `json:"nonce"`
				IssuedAtUnix    int64  `json:"issued_at_unix"`
				ExpiresAtUnix   int64  `json:"expires_at_unix"`
				SignatureB64URL string `json:"pop_signature_b64url"`
			}
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				t.Fatal(err)
			}
			challenge := WorkloadProfileChallenge{TranscriptVersion: WorkloadProfileTranscriptVersion, ChallengeID: request.ChallengeID, Nonce: request.Nonce, IssuedAtUnix: request.IssuedAtUnix, ExpiresAtUnix: request.ExpiresAtUnix}
			signature, err := base64.RawURLEncoding.DecodeString(request.SignatureB64URL)
			if err != nil || request.PolicyRef != policy || request.KeyID != keyID || !ed25519.Verify(publicKey, WorkloadProfilePoPTranscript(challenge, policy, keyID), signature) {
				t.Fatalf("invalid resolver proof request=%#v err=%v", request, err)
			}
			return workloadProfileHTTPResponse(http.StatusOK, activeWorkloadProfileResponse(policy, keyID, now), "private, no-store"), nil
		default:
			return workloadProfileHTTPResponse(http.StatusNotFound, `{"error":"not_found"}`, "no-store"), nil
		}
	})}
	client := WorkloadProfileClient{HTTPClient: httpClient, Now: func() time.Time { return now }}
	input := WorkloadProfileOptions{ControlURL: "https://control.example.test", EnrollmentPolicyRef: policy, KeyID: keyID, PrivateKey: privateKey}
	result, err := client.Resolve(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	if result.State != "active" || result.KeyID != keyID || result.SigningKID != "manual-generic-kid" || len(result.Profiles) != 1 || result.PolicyFingerprintSHA256 != WorkloadProfilePolicyFingerprint(policy) {
		t.Fatalf("result=%#v", result)
	}
	profile, err := result.Select(http.MethodGet, "/api/customers?active=true")
	if err != nil {
		t.Fatal(err)
	}
	if profile.KeyID != "manual-generic-kid" || profile.RequestBaseURL != "https://auth.example.test" || !profile.Matches(http.MethodGet, "/api/customers") {
		t.Fatalf("selected profile=%#v", profile)
	}
	if _, err := result.Select(http.MethodPost, "/api/customers"); err == nil || err.Error() != "workload_profile_not_found" {
		t.Fatalf("route mismatch error=%v", err)
	}
	if _, err := client.Resolve(context.Background(), input); err != nil {
		t.Fatal(err)
	}
	if challengeCalls != 1 || resolveCalls != 1 {
		t.Fatalf("cache calls challenge=%d resolve=%d", challengeCalls, resolveCalls)
	}
}

func TestWorkloadProfileClientReturnsPendingWithoutCaching(t *testing.T) {
	privateKey := testPrivateKey()
	now := time.Unix(1_760_000_000, 0).UTC()
	calls := 0
	client := WorkloadProfileClient{
		Now: func() time.Time { return now },
		HTTPClient: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			calls++
			switch r.URL.Path {
			case WorkloadProfileChallengePath:
				return workloadProfileHTTPResponse(http.StatusCreated, `{"transcript_version":"trustplane-workload-profile-resolution-pop-v1","challenge_id":"wpr-challenge-pending","nonce":"nonce-pending","issued_at_unix":1760000000,"expires_at_unix":1760000120}`, "no-store"), nil
			case WorkloadProfileResolvePath:
				response := workloadProfileHTTPResponse(http.StatusOK, `{"state":"pending","policy_fingerprint_sha256":"sha256:d7f60ca8aa8bea88c50f398650819a077890829fee871ddfae29fb8a61a637a3","key_id":"key-pending","signing_kid":"pending-kid","key_expires_at_unix":1760003600,"refresh_at_unix":1760000300,"retry_after_seconds":15,"profiles":[]}`, "no-store")
				response.Header.Set("Retry-After", "15")
				return response, nil
			default:
				return workloadProfileHTTPResponse(http.StatusNotFound, `{}`, "no-store"), nil
			}
		})},
	}
	input := WorkloadProfileOptions{ControlURL: "https://control.example.test", EnrollmentPolicyRef: "policy://pending", KeyID: "key-pending", PrivateKey: privateKey}
	// Use the local fingerprint, not a caller-provided policy claim.
	if got := WorkloadProfilePolicyFingerprint(input.EnrollmentPolicyRef); got != "sha256:d7f60ca8aa8bea88c50f398650819a077890829fee871ddfae29fb8a61a637a3" {
		t.Fatalf("fixture fingerprint=%q", got)
	}
	for i := 0; i < 2; i++ {
		result, err := client.Resolve(context.Background(), input)
		if err != nil {
			t.Fatal(err)
		}
		if result.State != "pending" || result.RetryAfter != WorkloadProfilePendingRetryAfter || len(result.Profiles) != 0 {
			t.Fatalf("pending result=%#v", result)
		}
	}
	if calls != 4 {
		t.Fatalf("pending was cached or retried unexpectedly: calls=%d", calls)
	}
}

func TestWorkloadProfileClientRejectsWrongBindingAndMissingNoStore(t *testing.T) {
	privateKey := testPrivateKey()
	now := time.Unix(1_760_000_000, 0).UTC()
	for _, test := range []struct {
		name         string
		body         string
		cacheControl string
		want         string
	}{
		{name: "policy binding", body: activeWorkloadProfileResponse("policy://different", "key-1", now), cacheControl: "no-store", want: "invalid_workload_profile_response"},
		{name: "missing no store", body: activeWorkloadProfileResponse("policy://one", "key-1", now), cacheControl: "private", want: "workload_profile_response_missing_no_store"},
	} {
		t.Run(test.name, func(t *testing.T) {
			client := WorkloadProfileClient{Now: func() time.Time { return now }, HTTPClient: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path == WorkloadProfileChallengePath {
					return workloadProfileHTTPResponse(http.StatusCreated, `{"transcript_version":"trustplane-workload-profile-resolution-pop-v1","challenge_id":"wpr-challenge-invalid","nonce":"nonce-invalid","issued_at_unix":1760000000,"expires_at_unix":1760000120}`, "no-store"), nil
				}
				return workloadProfileHTTPResponse(http.StatusOK, test.body, test.cacheControl), nil
			})}}
			_, err := client.Resolve(context.Background(), WorkloadProfileOptions{ControlURL: "https://control.example.test", EnrollmentPolicyRef: "policy://one", KeyID: "key-1", PrivateKey: privateKey})
			if err == nil || err.Error() != test.want {
				t.Fatalf("error=%v want=%q", err, test.want)
			}
		})
	}
}

func TestSelectWorkloadProfileRejectsZeroAndAmbiguousMatches(t *testing.T) {
	now := time.Unix(1_760_000_000, 0).UTC()
	profile := WorkloadSigningProfile{ProfileID: "wpr:one", ProfileVersion: WorkloadSigningProfileVersion, AuthBaseURL: "https://auth.example.test", KeyID: "key-1", KID: "manual-generic-kid", Subject: "workload:one", Issuer: "issuer", TrustDomain: "domain", Audience: "aud", CanonicalRouteID: "route-1", Method: "GET", RouteMatchType: "Exact", RoutePath: "/api/customers", AcknowledgedTargetConfigurationVersion: 1, ExpiresAt: now.Add(time.Hour), RefreshAt: now.Add(time.Minute)}
	if _, err := SelectWorkloadProfile([]WorkloadSigningProfile{profile}, http.MethodGet, "/api/orders"); err == nil || err.Error() != "workload_profile_not_found" {
		t.Fatalf("zero-match error=%v", err)
	}
	if _, err := SelectWorkloadProfile([]WorkloadSigningProfile{profile, profile}, http.MethodGet, "/api/customers"); err == nil || err.Error() != "ambiguous_workload_profile_match" {
		t.Fatalf("ambiguous-match error=%v", err)
	}
}

func TestWorkloadSigningProfileRejectsTemplateRouteMatchType(t *testing.T) {
	now := time.Unix(1_760_000_000, 0).UTC()
	profile := WorkloadSigningProfile{
		ProfileID: "wpr:template", ProfileVersion: WorkloadSigningProfileVersion,
		AuthBaseURL: "https://auth.example.test", KeyID: "key-1", KID: "manual-generic-kid",
		Subject: "workload:one", Issuer: "issuer", TrustDomain: "domain", Audience: "aud",
		CanonicalRouteID: "route-1", Method: "GET", RouteMatchType: "Template", RoutePath: "/api/{customer}",
		AcknowledgedTargetConfigurationVersion: 1, ExpiresAt: now.Add(time.Hour), RefreshAt: now.Add(time.Minute),
	}
	if err := profile.Validate(now); err == nil || err.Error() != "invalid_workload_profile_route_match_type" {
		t.Fatalf("Template route_match_type error=%v", err)
	}
}

func TestWorkloadProfileResponseRequiresFutureRefreshBoundaries(t *testing.T) {
	const policy = "policy://future-boundaries"
	const keyID = "key-future"
	now := time.Unix(1_760_000_000, 0).UTC()
	decodeActive := func(t *testing.T) workloadProfileResolveResponse {
		t.Helper()
		var response workloadProfileResolveResponse
		if err := json.Unmarshal([]byte(activeWorkloadProfileResponse(policy, keyID, now)), &response); err != nil {
			t.Fatal(err)
		}
		return response
	}
	for _, test := range []struct {
		name   string
		mutate func(*workloadProfileResolveResponse)
		want   string
	}{
		{name: "active top level refresh", mutate: func(response *workloadProfileResolveResponse) { response.RefreshAtUnix = now.Unix() }, want: "invalid_workload_profile_response"},
		{name: "active profile refresh", mutate: func(response *workloadProfileResolveResponse) { response.Profiles[0].RefreshAtUnix = now.Unix() }, want: "invalid_workload_profile_refresh"},
		{name: "pending boundaries", mutate: func(response *workloadProfileResolveResponse) {
			response.State, response.Profiles, response.RetryAfterSeconds, response.RefreshAtUnix = "pending", []workloadProfileResponseProfile{}, int64(WorkloadProfilePendingRetryAfter/time.Second), now.Unix()
		}, want: "invalid_workload_profile_response"},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := decodeActive(t)
			test.mutate(&response)
			_, err := validateWorkloadProfileResponse(response, policy, keyID, now)
			if err == nil || err.Error() != test.want {
				t.Fatalf("error=%v want=%q", err, test.want)
			}
		})
	}
}

func activeWorkloadProfileResponse(policy, keyID string, now time.Time) string {
	response := map[string]any{
		"state":                     "active",
		"policy_fingerprint_sha256": WorkloadProfilePolicyFingerprint(policy),
		"key_id":                    keyID,
		"signing_kid":               "manual-generic-kid",
		"key_expires_at_unix":       now.Add(time.Hour).Unix(),
		"refresh_at_unix":           now.Add(time.Minute).Unix(),
		"profiles": []map[string]any{{
			"profile_id": "wpr:sha256:customers", "profile_version": WorkloadSigningProfileVersion,
			"auth_base_url": "https://auth.example.test", "key_id": keyID, "kid": "manual-generic-kid",
			"subject": "workload:customers", "issuer": "https://issuer.example.test", "trust_domain": "example.test", "audience": "customers-api",
			"canonical_route_id": "customers.get", "method": "GET", "route_match_type": "Exact", "route_path": "/api/customers",
			"acknowledged_target_configuration_version": 7, "expires_at_unix": now.Add(time.Hour).Unix(), "refresh_at_unix": now.Add(time.Minute).Unix(),
		}},
	}
	raw, _ := json.Marshal(response)
	return string(raw)
}

func workloadProfileHTTPResponse(status int, body, cacheControl string) *http.Response {
	header := http.Header{"Content-Type": {"application/json"}}
	if cacheControl != "" {
		header.Set("Cache-Control", cacheControl)
	}
	return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(strings.NewReader(body))}
}
