package trustplane

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const conformanceDir = "testdata/conformance/v1"

type transcriptFixture struct {
	Version    string     `json:"version"`
	Kind       string     `json:"kind"`
	RawRequest rawRequest `json:"raw_request"`
	Transcript transcript `json:"transcript"`
	Canonical  canonical  `json:"canonical"`
}

type rawRequest struct {
	Query    string   `json:"query"`
	BodyUTF8 string   `json:"body_utf8"`
	Headers  []Header `json:"headers"`
}

type transcript struct {
	Method          string `json:"method"`
	Scheme          string `json:"scheme"`
	Authority       string `json:"authority"`
	Path            string `json:"path"`
	Audience        string `json:"audience"`
	RouteID         string `json:"route_id"`
	ContentEncoding string `json:"content_encoding"`
	Headers         struct {
		AllowList []string `json:"allow_list"`
	} `json:"headers"`
	BodySHA256  string `json:"body_sha256"`
	PassportJTI string `json:"passport_jti"`
	Nonce       string `json:"nonce"`
	IssuedAt    int64  `json:"issued_at"`
	KeyBinding  string `json:"key_binding"`
}

type canonical struct {
	Lines  []string `json:"lines"`
	SHA256 string   `json:"sha256"`
}

type bodyFixture struct {
	Vectors []struct {
		ID        string `json:"id"`
		BytesUTF8 string `json:"bytes_utf8"`
		SHA256    string `json:"sha256"`
	} `json:"vectors"`
}

func TestBuildRequestMatchesTranscriptV1ConformanceVectors(t *testing.T) {
	for _, name := range []string{
		"transcript-v1.json",
		"transcript-v1.ambiguous-query-headers.json",
	} {
		t.Run(name, func(t *testing.T) {
			fixture := readTranscriptFixture(t, name)
			material, err := BuildRequest(requestInputFromFixture(fixture))
			if err != nil {
				t.Fatal(err)
			}
			if material.TranscriptSHA256 != fixture.Canonical.SHA256 {
				t.Fatalf("transcript sha=%s, want %s", material.TranscriptSHA256, fixture.Canonical.SHA256)
			}
			if material.BodySHA256 != fixture.Transcript.BodySHA256 {
				t.Fatalf("body sha=%s, want %s", material.BodySHA256, fixture.Transcript.BodySHA256)
			}
			if got, want := strings.Join(material.CanonicalLines, "\n"), strings.Join(fixture.Canonical.Lines, "\n"); got != want {
				t.Fatalf("canonical lines=\n%s\nwant:\n%s", got, want)
			}
		})
	}
}

func TestBodySHA256MatchesConformanceVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(conformanceDir, "body-sha256-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fixture bodyFixture
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	for _, vector := range fixture.Vectors {
		t.Run(vector.ID, func(t *testing.T) {
			if got := BodySHA256([]byte(vector.BytesUTF8)); got != vector.SHA256 {
				t.Fatalf("BodySHA256=%s, want %s", got, vector.SHA256)
			}
		})
	}
}

func TestSignRequestBuildsAdapterReadyHeaders(t *testing.T) {
	fixture := readTranscriptFixture(t, "transcript-v1.json")
	pub, priv := fixedKey()
	req := softwareRequestInputFromFixture(fixture)
	token := fixtureTokenWithCNF(fixture, SoftwareKeyBinding, pub)
	material, err := BuildRequest(req)
	if err != nil {
		t.Fatal(err)
	}

	signed, err := SignRequest(ProofInput{
		Request:       req,
		PassportToken: token,
		PrivateKey:    priv,
		KeyID:         "proof-key-1",
		SignerClass:   SoftwareKeyBinding,
	})
	if err != nil {
		t.Fatal(err)
	}

	assertHeader(t, signed.Headers, HeaderAuthorization, DefaultAuthorizationType+" "+token)
	assertHeader(t, signed.Headers, HeaderTranscriptSHA256, material.TranscriptSHA256)
	assertHeader(t, signed.Headers, HeaderNonce, fixture.Transcript.Nonce)
	assertHeader(t, signed.Headers, HeaderBodySHA256, fixture.Transcript.BodySHA256)
	if signed.Headers[HeaderProof] == "" {
		t.Fatalf("missing %s", HeaderProof)
	}
	digest, err := hex.DecodeString(signed.TranscriptSHA256)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := base64.RawURLEncoding.DecodeString(signed.Headers[HeaderProof])
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(pub, digest, signature) {
		t.Fatalf("proof signature did not verify")
	}
	if signed.KeyID != "proof-key-1" || signed.SignerClass != SoftwareKeyBinding {
		t.Fatalf("unexpected key metadata: key_id=%q signer_class=%q", signed.KeyID, signed.SignerClass)
	}
}

func TestSignRequestDerivesPassportBoundFieldsWithoutRepairingConflicts(t *testing.T) {
	fixture := readTranscriptFixture(t, "transcript-v1.ambiguous-query-headers.json")
	pub, priv := fixedKey()
	wantReq := softwareRequestInputFromFixture(fixture)
	want, err := BuildRequest(wantReq)
	if err != nil {
		t.Fatal(err)
	}
	req := wantReq
	req.Audience = ""
	req.PassportJTI = ""
	req.IssuedAtUnix = 0
	req.KeyBinding = ""

	signed, err := SignRequest(ProofInput{
		Request:       req,
		PassportToken: fixtureTokenWithCNF(fixture, SoftwareKeyBinding, pub),
		PrivateKey:    priv,
	})
	if err != nil {
		t.Fatal(err)
	}
	if signed.TranscriptSHA256 != want.TranscriptSHA256 {
		t.Fatalf("transcript sha=%s, want %s", signed.TranscriptSHA256, want.TranscriptSHA256)
	}
}

func TestSignRequestRejectsPassportBindingFailures(t *testing.T) {
	fixture := readTranscriptFixture(t, "transcript-v1.json")
	pub, priv := fixedKey()
	otherPub, _ := otherFixedKey()
	req := softwareRequestInputFromFixture(fixture)

	tests := []struct {
		name    string
		token   string
		wantErr string
	}{
		{name: "missing audience", token: fixtureTokenWithClaims(fixture, SoftwareKeyBinding, pub, map[string]any{"aud": ""}), wantErr: "passport_missing_aud"},
		{name: "missing jti", token: fixtureTokenWithClaims(fixture, SoftwareKeyBinding, pub, map[string]any{"jti": ""}), wantErr: "passport_missing_jti"},
		{name: "missing iat", token: fixtureTokenWithClaims(fixture, SoftwareKeyBinding, pub, map[string]any{"iat": nil}), wantErr: "passport_missing_iat"},
		{name: "missing kid", token: fixtureTokenWithCNFRaw(fixture, SoftwareKeyBinding, base64.RawURLEncoding.EncodeToString(pub), map[string]any{"kid": ""}), wantErr: "passport_missing_cnf_kid"},
		{name: "missing public key", token: fixtureTokenWithCNFRaw(fixture, SoftwareKeyBinding, "", nil), wantErr: "passport_missing_cnf_public_key_b64url"},
		{name: "invalid public key base64url", token: fixtureTokenWithCNFRaw(fixture, SoftwareKeyBinding, "not base64url", nil), wantErr: "invalid_cnf_public_key_b64url"},
		{name: "wrong public key length", token: fixtureTokenWithCNFRaw(fixture, SoftwareKeyBinding, base64.RawURLEncoding.EncodeToString([]byte("short")), nil), wantErr: "invalid_cnf_public_key_size"},
		{name: "mismatched public key", token: fixtureTokenWithCNF(fixture, SoftwareKeyBinding, otherPub), wantErr: "cnf_public_key_mismatch"},
		{name: "missing key binding", token: fixtureTokenWithCNFRaw(fixture, "", base64.RawURLEncoding.EncodeToString(pub), nil), wantErr: "passport_missing_cnf_key_binding"},
		{name: "non canonical software binding", token: fixtureTokenWithCNF(fixture, "Software", pub), wantErr: "local_raw_key_supports_only_software_key_binding"},
		{name: "hardware local binding", token: fixtureTokenWithCNF(fixture, "hardware_local", pub), wantErr: "local_raw_key_supports_only_software_key_binding"},
		{name: "attested workload binding", token: fixtureTokenWithCNF(fixture, "attested_workload", pub), wantErr: "local_raw_key_supports_only_software_key_binding"},
		{name: "remote kms binding", token: fixtureTokenWithCNF(fixture, "remote_kms", pub), wantErr: "local_raw_key_supports_only_software_key_binding"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := SignRequest(ProofInput{Request: req, PassportToken: tt.token, PrivateKey: priv})
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error=%v, want %q", err, tt.wantErr)
			}
		})
	}
}

func TestSignRequestRejectsCallerFieldConflicts(t *testing.T) {
	fixture := readTranscriptFixture(t, "transcript-v1.json")
	pub, priv := fixedKey()
	token := fixtureTokenWithCNF(fixture, SoftwareKeyBinding, pub)
	base := softwareRequestInputFromFixture(fixture)

	tests := []struct {
		name    string
		mutate  func(*RequestInput, *ProofInput)
		wantErr string
	}{
		{name: "audience conflict", mutate: func(req *RequestInput, _ *ProofInput) { req.Audience = "other-api" }, wantErr: "passport_audience_mismatch"},
		{name: "jti conflict", mutate: func(req *RequestInput, _ *ProofInput) { req.PassportJTI = "other-jti" }, wantErr: "passport_jti_mismatch"},
		{name: "iat conflict", mutate: func(req *RequestInput, _ *ProofInput) { req.IssuedAtUnix++ }, wantErr: "passport_iat_mismatch"},
		{name: "kid conflict", mutate: func(_ *RequestInput, in *ProofInput) { in.KeyID = "other-kid" }, wantErr: "passport_cnf_kid_mismatch"},
		{name: "request key binding conflict", mutate: func(req *RequestInput, _ *ProofInput) { req.KeyBinding = "hardware_local" }, wantErr: "local_raw_key_supports_only_software_key_binding"},
		{name: "signer class conflict", mutate: func(_ *RequestInput, in *ProofInput) { in.SignerClass = "attested_workload" }, wantErr: "local_raw_key_supports_only_software_key_binding"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := base
			input := ProofInput{Request: req, PassportToken: token, PrivateKey: priv, KeyID: "proof-key-1"}
			tt.mutate(&req, &input)
			input.Request = req
			_, err := SignRequest(input)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error=%v, want %q", err, tt.wantErr)
			}
		})
	}
}

func TestMissingInputsReturnClearErrors(t *testing.T) {
	if _, err := BuildRequest(RequestInput{}); err == nil || !strings.Contains(err.Error(), "missing_") {
		t.Fatalf("BuildRequest error=%v, want missing_*", err)
	}
	_, priv := fixedKey()
	if _, err := SignRequest(ProofInput{PrivateKey: priv}); err == nil || err.Error() != "missing_passport_token" {
		t.Fatalf("missing token error=%v", err)
	}
	if _, err := SignRequest(ProofInput{PassportToken: "header.payload.signature"}); err == nil || err.Error() != "missing_private_key" {
		t.Fatalf("missing key error=%v", err)
	}
}

func requestInputFromFixture(fixture transcriptFixture) RequestInput {
	return RequestInput{
		Method:            fixture.Transcript.Method,
		Scheme:            fixture.Transcript.Scheme,
		Authority:         fixture.Transcript.Authority,
		Path:              fixture.Transcript.Path,
		RawQuery:          fixture.RawRequest.Query,
		Audience:          fixture.Transcript.Audience,
		RouteID:           fixture.Transcript.RouteID,
		ContentEncoding:   fixture.Transcript.ContentEncoding,
		Body:              []byte(fixture.RawRequest.BodyUTF8),
		Headers:           fixture.RawRequest.Headers,
		HeaderAllowList:   fixture.Transcript.Headers.AllowList,
		PassportJTI:       fixture.Transcript.PassportJTI,
		Nonce:             fixture.Transcript.Nonce,
		IssuedAtUnix:      fixture.Transcript.IssuedAt,
		KeyBinding:        fixture.Transcript.KeyBinding,
		TimeBucketSeconds: DefaultTimeBucketSeconds,
	}
}

func softwareRequestInputFromFixture(fixture transcriptFixture) RequestInput {
	req := requestInputFromFixture(fixture)
	req.KeyBinding = SoftwareKeyBinding
	return req
}

func readTranscriptFixture(t *testing.T, name string) transcriptFixture {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(conformanceDir, name))
	if err != nil {
		t.Fatal(err)
	}
	var fixture transcriptFixture
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	return fixture
}

func fixedKey() (ed25519.PublicKey, ed25519.PrivateKey) {
	seed := []byte{
		0, 1, 2, 3, 4, 5, 6, 7,
		8, 9, 10, 11, 12, 13, 14, 15,
		16, 17, 18, 19, 20, 21, 22, 23,
		24, 25, 26, 27, 28, 29, 30, 31,
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	return pub, priv
}

func otherFixedKey() (ed25519.PublicKey, ed25519.PrivateKey) {
	seed := []byte{
		31, 30, 29, 28, 27, 26, 25, 24,
		23, 22, 21, 20, 19, 18, 17, 16,
		15, 14, 13, 12, 11, 10, 9, 8,
		7, 6, 5, 4, 3, 2, 1, 0,
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	return pub, priv
}

func fixtureTokenWithCNF(fixture transcriptFixture, keyBinding string, publicKey ed25519.PublicKey) string {
	return fixtureTokenWithCNFRaw(fixture, keyBinding, base64.RawURLEncoding.EncodeToString(publicKey), nil)
}

func fixtureTokenWithCNFRaw(fixture transcriptFixture, keyBinding string, publicKeyB64URL string, cnfOverride map[string]any) string {
	cnf := map[string]any{"kid": "proof-key-1"}
	if keyBinding != "" {
		cnf["key_binding"] = keyBinding
	}
	if publicKeyB64URL != "" {
		cnf["public_key_b64url"] = publicKeyB64URL
	}
	for key, value := range cnfOverride {
		if value == nil {
			delete(cnf, key)
		} else {
			cnf[key] = value
		}
	}
	return fixtureTokenWithClaims(fixture, keyBinding, nil, map[string]any{"cnf": cnf})
}

func fixtureTokenWithClaims(fixture transcriptFixture, keyBinding string, publicKey ed25519.PublicKey, overrides map[string]any) string {
	cnf := map[string]any{"kid": "proof-key-1"}
	if keyBinding != "" {
		cnf["key_binding"] = keyBinding
	}
	if publicKey != nil {
		cnf["public_key_b64url"] = base64.RawURLEncoding.EncodeToString(publicKey)
	}
	payload := map[string]any{
		"aud": fixture.Transcript.Audience,
		"iat": fixture.Transcript.IssuedAt,
		"jti": fixture.Transcript.PassportJTI,
		"cnf": cnf,
	}
	for key, value := range overrides {
		if value == nil {
			delete(payload, key)
		} else {
			payload[key] = value
		}
	}
	header := encodeJWTPart(map[string]any{"alg": "EdDSA", "typ": "JWT"})
	return header + "." + encodeJWTPart(payload) + ".signature"
}

func encodeJWTPart(value map[string]any) string {
	raw, err := json.Marshal(value)
	if err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(raw)
}

func assertHeader(t *testing.T, headers map[string]string, name string, want string) {
	t.Helper()
	if got := headers[name]; got != want {
		t.Fatalf("%s=%q, want %q", name, got, want)
	}
}
