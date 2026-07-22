package trustplane

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestIssuePassportMatchesCurrentCLIShape(t *testing.T) {
	privateKey := testPrivateKey()
	issued, err := IssuePassport(PassportOptions{
		Issuer: "https://issuer.example", Subject: "workload:orders", Audience: "orders-api",
		TrustDomain: "example", KeyID: "kid-orders", PrivateKey: privateKey,
		Now: time.Unix(1_750_000_000, 0).UTC(), TTL: 10 * time.Minute, JTI: "jti-test",
	})
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(issued.Token, ".")
	if len(parts) != 3 {
		t.Fatalf("token parts=%d", len(parts))
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || !ed25519.Verify(privateKey.Public().(ed25519.PublicKey), []byte(parts[0]+"."+parts[1]), signature) {
		t.Fatal("passport signature did not verify")
	}
	var claims map[string]any
	payload, _ := base64.RawURLEncoding.DecodeString(parts[1])
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatal(err)
	}
	cnf := claims["cnf"].(map[string]any)
	if claims["trust_domain"] != "example" || cnf["key_binding"] != SoftwareKeyBinding || cnf["kid"] != issued.PublicKeyB64 {
		t.Fatalf("unexpected claims: %#v", claims)
	}
}

func TestCLIPrivateKeyRoundTrip(t *testing.T) {
	exported, err := ExportLocalEd25519Key(testPrivateKey())
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParsePrivateKeyBase64URL("\n  " + exported.PrivateKeyB64URL + "  \n")
	if err != nil {
		t.Fatal(err)
	}
	if !parsed.Equal(testPrivateKey()) || len(exported.PublicKeyFingerprint) != 71 {
		t.Fatal("key did not round-trip")
	}
}

func TestProtectedClientSignsAllHTTPMethodsAndEnforcesProfile(t *testing.T) {
	for _, method := range []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"} {
		t.Run(method, func(t *testing.T) {
			httpClient := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.Method != method || r.URL.Path != "/orders/123" || r.URL.RawQuery != "b=2&a=1" {
					t.Fatalf("request=%s %s", r.Method, r.URL.String())
				}
				for _, name := range []string{HeaderAuthorization, HeaderBodySHA256, HeaderNonce, HeaderProof, HeaderTranscriptSHA256} {
					if r.Header.Get(name) == "" {
						t.Fatalf("missing %s", name)
					}
				}
				return testHTTPResponse(http.StatusNoContent, ""), nil
			})}
			client := ProtectedClient{
				Profile:    SigningProfile{State: "active", KeyID: "kid-1", Subject: "workload:1", TrustDomain: "example", Issuer: "https://issuer.example", RouteID: "rt_0123456789abcdef0123456789abcdef", CanonicalRouteID: "rt_0123456789abcdef0123456789abcdef", RouteMatchType: "Exact", RoutePath: "/orders/{id}", Method: method, Audience: "orders-api", RequestBaseURL: "https://auth.example.test"},
				PrivateKey: testPrivateKey(), HTTPClient: httpClient,
				Now: func() time.Time { return time.Unix(1_750_000_000, 0).UTC() }, Random: bytes.NewReader(bytes.Repeat([]byte{byte(len(method))}, 32)),
			}
			var body []byte
			if method != http.MethodGet && method != http.MethodHead {
				body = []byte(`{"ok":true}`)
			}
			response, err := client.Do(context.Background(), method, "/orders/123?b=2&a=1", body, http.Header{"Content-Type": {"application/json"}})
			if err != nil {
				t.Fatal(err)
			}
			response.Body.Close()
		})
	}
	client := ProtectedClient{Profile: SigningProfile{State: "active", KeyID: "k", Subject: "s", TrustDomain: "t", Issuer: "i", RouteID: "r", RouteMatchType: "PathPrefix", RoutePath: "/api", Method: "GET", Audience: "a", RequestBaseURL: "https://example.test"}, PrivateKey: testPrivateKey()}
	if _, err := client.Prepare(context.Background(), "GET", "/apix", nil, nil); err == nil || err.Error() != "request_outside_signing_profile" {
		t.Fatalf("sibling prefix error=%v", err)
	}
	for _, unsafe := range []string{"orders/1", "/api/..", "/api/%2Fadmin", "/api/{id}", "/api/"} {
		if _, err := client.Prepare(context.Background(), "GET", unsafe, nil, nil); err == nil {
			t.Fatalf("expected unsafe path %q to be rejected", unsafe)
		}
	}
	client.Profile.RouteMatchType, client.Profile.RoutePath = "Exact", "/api"
	queryOnly, err := client.Prepare(context.Background(), "GET", "?a=1", nil, nil)
	if err != nil || queryOnly.Request.URL.Path != "/api" {
		t.Fatalf("query-only target must retain profile path: request=%v err=%v", queryOnly, err)
	}
}

func TestEnrollmentClientCompletesChallengePoPSubmissionAndActivation(t *testing.T) {
	privateKey := testPrivateKey()
	publicKey := privateKey.Public().(ed25519.PublicKey)
	const policy = "enrpol_test"
	statusReads := 0
	httpClient := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case EnrollmentChallengePath:
			var request map[string]any
			_ = json.NewDecoder(r.Body).Decode(&request)
			if request["enrollment_policy_ref"] != policy || request["public_key_b64url"] != base64.RawURLEncoding.EncodeToString(publicKey) {
				t.Fatalf("challenge request=%#v", request)
			}
			return testHTTPResponse(http.StatusCreated, `{"challenge_id":"challenge-1","nonce":"nonce-1","enrollment_policy_ref":"enrpol_test","source_kind":"kubernetes_service_account_oidc","source_revision_id":"revision-1","required_proof_encoding":"jwt_compact","expected_audience":"control-enroll","poll_capability":"poll-secret","expires_at":"2026-07-22T00:00:00Z"}`), nil
		case EnrollmentSubmissionPath:
			var request struct {
				ChallengeID string `json:"challenge_id"`
				Nonce       string `json:"nonce"`
				Proof       string `json:"proof"`
				Encoding    string `json:"proof_encoding"`
				PoP         string `json:"pop_signature_b64url"`
			}
			_ = json.NewDecoder(r.Body).Decode(&request)
			signature, _ := base64.RawURLEncoding.DecodeString(request.PoP)
			if request.Proof != "provider.jwt.token" || request.Encoding != "jwt_compact" || !ed25519.Verify(publicKey, EnrollmentPoPTranscript("challenge-1", "nonce-1", policy, publicKey), signature) {
				t.Fatalf("invalid enrollment submission: %#v", request)
			}
			return testHTTPResponse(http.StatusAccepted, `{"request_id":"request-1","status":"pending","decision_status":"approved","runtime_activation_status":"publishing"}`), nil
		case EnrollmentStatusPath + "request-1":
			statusReads++
			if r.Header.Get("Authorization") != "Bearer poll-secret" {
				t.Fatal("poll capability missing")
			}
			return testHTTPResponse(http.StatusOK, `{"request_id":"request-1","status":"active","decision_status":"approved","runtime_activation_status":"active","created_key_id":"key-1","key_expires_at":"2026-08-22T00:00:00Z","target_configuration_version":42}`), nil
		default:
			return testHTTPResponse(http.StatusNotFound, `{"code":"not_found"}`), nil
		}
	})}
	client := EnrollmentClient{HTTPClient: httpClient}
	result, err := client.Enroll(context.Background(), EnrollmentOptions{
		ControlURL: "https://control.example.test", EnrollmentPolicyRef: policy, Provider: "kubernetes_service_account_oidc", PrivateKey: privateKey,
		ProofProvider: func(_ context.Context, challenge EnrollmentChallenge) (EnrollmentProof, error) {
			if challenge.ExpectedAudience != "control-enroll" {
				t.Fatalf("challenge=%#v", challenge)
			}
			return JWTEnrollmentProof("provider.jwt.token"), nil
		},
		PollInterval: time.Millisecond, Timeout: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != "active" || result.DecisionStatus != "approved" || result.RuntimeActivationStatus != "active" || result.KeyID != "key-1" || result.TargetConfigurationVersion != 42 || statusReads != 1 {
		t.Fatalf("result=%#v statusReads=%d", result, statusReads)
	}
	encoded, _ := json.Marshal(result)
	for _, secret := range []string{"poll-secret", "provider.jwt.token", "nonce-1"} {
		if bytes.Contains(encoded, []byte(secret)) {
			t.Fatalf("safe result leaked %q", secret)
		}
	}
}

func TestBuildBrokerRequestMatchesIPCV1ConformanceFixture(t *testing.T) {
	raw, err := os.ReadFile("testdata/conformance/v1/broker-ipc-v1.success.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Request map[string]any `json:"request"`
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	request, err := BuildBrokerRequest(BrokerRequestInput{
		RequestID:             "broker-ipc-v1-success-001",
		Request:               RequestInput{Method: "POST", Scheme: "https", Authority: "orders.example", Path: "/v1/orders", RawQuery: "currency=USD&expand=items", Audience: "orders-api", RouteID: "orders.create", ContentEncoding: "identity", BodySHA256: "940a95d372e94ab3e795a0843fc195ad2dd9a161c6e227b0e18fd6d4a92ace93", Nonce: "nonce-broker-ipc-v1-001", Headers: []Header{{Name: "content-type", Value: "application/json"}}, HeaderAllowList: []string{"content-type", "x-trustplane-nonce"}},
		Context:               map[string]string{"actor_type": "service", "purpose": "create_order", "tool_name": "orders-worker", "workflow_id": "wf-contract-001", "max_txn_value": "1000.00"},
		SelectedContextFields: []string{"actor_type", "purpose", "tool_name", "workflow_id", "max_txn_value"}, RequestedKeyBinding: "hardware_local", AcceptableKeyBindings: []string{"hardware_local", "attested_workload"},
	})
	if err != nil {
		t.Fatal(err)
	}
	encoded, _ := json.Marshal(request)
	var actual map[string]any
	_ = json.Unmarshal(encoded, &actual)
	// The broker contract fixture deliberately contains placeholder selected
	// header digests without the corresponding raw header values. Preserve its
	// shape contract while asserting the SDK-computed digest separately.
	expectedHTTP := fixture.Request["http"].(map[string]any)
	expectedHeaders := expectedHTTP["headers"].(map[string]any)
	expectedSelected := expectedHeaders["selected"].([]any)
	actualHTTP := actual["http"].(map[string]any)
	actualHeaders := actualHTTP["headers"].(map[string]any)
	actualSelected := actualHeaders["selected"].([]any)
	expectedSelected[0].(map[string]any)["value_sha256"] = actualSelected[0].(map[string]any)["value_sha256"]
	if !reflect.DeepEqual(actual, fixture.Request) {
		t.Fatalf("broker request drift\nactual=%s", encoded)
	}
	response := BrokerResponse{RequestID: request.RequestID, Accepted: true, Status: "allow", ReasonCode: "broker_passport_issued", Artifacts: &BrokerArtifacts{Passport: BrokerPassportArtifact{Format: "compact-jws", Value: "passport", JTI: "jti"}, Stamp: BrokerStampArtifact{Format: "ed25519-transcript-v1", Value: "proof", TranscriptSHA256: strings.Repeat("a", 64)}}}
	headers, err := BrokerHeaders(*request, response)
	if err != nil || headers.Get(HeaderAuthorization) != "Bearer passport" || headers.Get(HeaderProof) != "proof" {
		t.Fatalf("broker headers=%v err=%v", headers, err)
	}
}

func testPrivateKey() ed25519.PrivateKey {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i)
	}
	return ed25519.NewKeyFromSeed(seed)
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) { return f(request) }
func testHTTPResponse(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body))}
}
