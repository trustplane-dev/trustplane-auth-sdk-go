package trustplane

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strings"
)

const (
	BrokerIPCV1Version     = "trustplane-broker-ipc-v1"
	BrokerIPCV1Kind        = "broker_ipc_exchange"
	BrokerProtocol         = "local-json-ipc"
	BrokerOperationIssue   = "issue_request_bound_passport"
	BrokerKeyBindingIntent = "route_policy_minimum"
	MaxBrokerResponseBytes = 1 << 20
)

type BrokerRequestInput struct {
	RequestID             string
	Request               RequestInput
	Context               map[string]string
	SelectedContextFields []string
	RequestedKeyBinding   string
	AcceptableKeyBindings []string
	AllowSoftwareFallback bool
}

type BrokerRequest struct {
	RequestID  string                  `json:"request_id"`
	Protocol   string                  `json:"protocol"`
	Operation  string                  `json:"operation"`
	HTTP       BrokerHTTPRequest       `json:"http"`
	Context    BrokerContextRequest    `json:"ctx"`
	KeyBinding BrokerKeyBindingRequest `json:"key_binding"`
	rawHeaders map[string]string
}

type BrokerHTTPRequest struct {
	Method          string              `json:"method"`
	Scheme          string              `json:"scheme"`
	Authority       string              `json:"authority"`
	Path            string              `json:"path"`
	ContentEncoding string              `json:"content_encoding"`
	Query           BrokerQueryRequest  `json:"query"`
	Headers         BrokerHeaderRequest `json:"headers"`
	Audience        string              `json:"audience"`
	RouteID         string              `json:"route_id"`
	BodySHA256      string              `json:"body_sha256"`
	Nonce           string              `json:"nonce"`
}

type BrokerQueryRequest struct {
	Raw           string `json:"raw"`
	Normalization string `json:"normalization"`
	Normalized    string `json:"normalized"`
	SHA256        string `json:"sha256"`
}
type BrokerHeaderRequest struct {
	AllowList []string               `json:"allow_list"`
	Selected  []BrokerSelectedHeader `json:"selected"`
}
type BrokerSelectedHeader struct {
	Name        string `json:"name"`
	ValueSHA256 string `json:"value_sha256"`
}
type BrokerContextRequest struct {
	SelectedFields []string          `json:"selected_fields"`
	Values         map[string]string `json:"values"`
}
type BrokerKeyBindingRequest struct {
	Intent                string   `json:"intent"`
	RequestedKeyBinding   string   `json:"requested_key_binding"`
	AcceptableKeyBindings []string `json:"acceptable_key_bindings"`
	AllowSoftwareFallback bool     `json:"allow_software_fallback"`
}

type BrokerResponse struct {
	RequestID  string           `json:"request_id"`
	Accepted   bool             `json:"accepted"`
	Status     string           `json:"status"`
	ReasonCode string           `json:"reason_code"`
	IssuedAt   int64            `json:"issued_at"`
	ExpiresAt  int64            `json:"expires_at"`
	Artifacts  *BrokerArtifacts `json:"artifacts"`
	Error      *BrokerError     `json:"error"`
}
type BrokerArtifacts struct {
	Passport BrokerPassportArtifact `json:"passport"`
	Stamp    BrokerStampArtifact    `json:"stamp"`
}
type BrokerPassportArtifact struct {
	Format string `json:"format"`
	Value  string `json:"value"`
	JTI    string `json:"jti"`
}
type BrokerStampArtifact struct {
	Format           string `json:"format"`
	Value            string `json:"value"`
	TranscriptSHA256 string `json:"transcript_sha256"`
}
type BrokerError struct {
	Code      string            `json:"code"`
	Message   string            `json:"message"`
	Retryable bool              `json:"retryable"`
	Details   map[string]string `json:"details,omitempty"`
}

func BuildBrokerRequest(input BrokerRequestInput) (*BrokerRequest, error) {
	req := input.Request
	if err := validateConcreteRequestPath(strings.TrimSpace(req.Path), strings.TrimSpace(req.Path)); err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.Nonce) == "" {
		generated, err := randomBrokerHex(16)
		if err != nil {
			return nil, err
		}
		req.Nonce = generated
	}
	requestID := strings.TrimSpace(input.RequestID)
	if requestID == "" {
		generated, err := randomBrokerHex(8)
		if err != nil {
			return nil, err
		}
		requestID = "broker-client-" + generated
	}
	normalized, err := normalizeQueryRFC3986SortKeysValues(strings.TrimPrefix(strings.TrimSpace(req.RawQuery), "?"))
	if err != nil {
		return nil, err
	}
	allowList := canonicalAllowList(req.HeaderAllowList)
	rawHeaders := map[string]string{}
	for _, header := range req.Headers {
		name := strings.ToLower(strings.TrimSpace(header.Name))
		if name != "" {
			rawHeaders[name] = strings.TrimSpace(header.Value)
		}
	}
	rawHeaders["x-trustplane-nonce"] = strings.TrimSpace(req.Nonce)
	if len(allowList) == 0 {
		for name := range rawHeaders {
			allowList = append(allowList, name)
		}
		sort.Strings(allowList)
	}
	selected := make([]BrokerSelectedHeader, 0, len(allowList))
	for _, name := range allowList {
		value, ok := rawHeaders[name]
		if !ok {
			return nil, fmt.Errorf("covered_header_missing: %s", name)
		}
		selected = append(selected, BrokerSelectedHeader{Name: name, ValueSHA256: sha256Hex(value)})
	}
	bodyHash := strings.TrimSpace(req.BodySHA256)
	if bodyHash == "" {
		bodyHash = BodySHA256(req.Body)
	}
	contentEncoding := strings.ToLower(strings.TrimSpace(req.ContentEncoding))
	if contentEncoding == "" {
		contentEncoding = "identity"
	}
	requested := strings.TrimSpace(input.RequestedKeyBinding)
	if requested == "" {
		requested = SoftwareKeyBinding
	}
	acceptable := append([]string(nil), input.AcceptableKeyBindings...)
	if len(acceptable) == 0 {
		acceptable = []string{requested}
	}
	selectedContext := append([]string(nil), input.SelectedContextFields...)
	if len(selectedContext) == 0 {
		for name := range input.Context {
			selectedContext = append(selectedContext, name)
		}
		sort.Strings(selectedContext)
	}
	result := &BrokerRequest{
		RequestID: requestID, Protocol: BrokerProtocol, Operation: BrokerOperationIssue,
		HTTP:       BrokerHTTPRequest{Method: strings.ToUpper(strings.TrimSpace(req.Method)), Scheme: strings.ToLower(strings.TrimSpace(req.Scheme)), Authority: strings.ToLower(strings.TrimSpace(req.Authority)), Path: strings.TrimSpace(req.Path), ContentEncoding: contentEncoding, Query: BrokerQueryRequest{Raw: strings.TrimPrefix(strings.TrimSpace(req.RawQuery), "?"), Normalization: QueryNormalizationRFC3986, Normalized: normalized, SHA256: sha256Hex(normalized)}, Headers: BrokerHeaderRequest{AllowList: allowList, Selected: selected}, Audience: strings.TrimSpace(req.Audience), RouteID: strings.TrimSpace(req.RouteID), BodySHA256: bodyHash, Nonce: strings.TrimSpace(req.Nonce)},
		Context:    BrokerContextRequest{SelectedFields: selectedContext, Values: copyStringMap(input.Context)},
		KeyBinding: BrokerKeyBindingRequest{Intent: BrokerKeyBindingIntent, RequestedKeyBinding: requested, AcceptableKeyBindings: acceptable, AllowSoftwareFallback: input.AllowSoftwareFallback}, rawHeaders: rawHeaders,
	}
	for name, value := range map[string]string{"method": result.HTTP.Method, "scheme": result.HTTP.Scheme, "authority": result.HTTP.Authority, "path": result.HTTP.Path, "audience": result.HTTP.Audience, "route_id": result.HTTP.RouteID, "nonce": result.HTTP.Nonce} {
		if value == "" {
			return nil, fmt.Errorf("missing_%s", name)
		}
	}
	return result, nil
}

func CallBroker(ctx context.Context, socketPath string, request BrokerRequest) (*BrokerResponse, error) {
	if strings.TrimSpace(socketPath) == "" {
		return nil, errors.New("missing_socket_path")
	}
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "unix", socketPath)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	envelope := struct {
		Version string        `json:"version"`
		Kind    string        `json:"kind"`
		Request BrokerRequest `json:"request"`
	}{BrokerIPCV1Version, BrokerIPCV1Kind, request}
	if err := json.NewEncoder(conn).Encode(envelope); err != nil {
		return nil, err
	}
	limited := &ioLimitedReader{reader: bufio.NewReader(conn), remaining: MaxBrokerResponseBytes}
	var response BrokerResponse
	if err := json.NewDecoder(limited).Decode(&response); err != nil {
		return nil, err
	}
	if response.RequestID != request.RequestID {
		return nil, errors.New("broker_response_request_id_mismatch")
	}
	return &response, nil
}

func BrokerHeaders(request BrokerRequest, response BrokerResponse) (http.Header, error) {
	if !response.Accepted || response.Artifacts == nil {
		return nil, errors.New("broker_response_not_accepted")
	}
	if response.Artifacts.Passport.Format != "compact-jws" || strings.TrimSpace(response.Artifacts.Passport.Value) == "" || strings.TrimSpace(response.Artifacts.Passport.JTI) == "" || response.Artifacts.Stamp.Format != "ed25519-transcript-v1" || strings.TrimSpace(response.Artifacts.Stamp.Value) == "" || !validSHA256Hex(response.Artifacts.Stamp.TranscriptSHA256) {
		return nil, errors.New("broker_response_invalid")
	}
	headers := make(http.Header)
	for name, value := range request.rawHeaders {
		if name != "x-trustplane-nonce" && strings.TrimSpace(value) != "" {
			headers.Set(name, value)
		}
	}
	headers.Set(HeaderAuthorization, "Bearer "+response.Artifacts.Passport.Value)
	headers.Set(HeaderProof, response.Artifacts.Stamp.Value)
	headers.Set(HeaderTranscriptSHA256, response.Artifacts.Stamp.TranscriptSHA256)
	headers.Set(HeaderNonce, request.HTTP.Nonce)
	headers.Set(HeaderBodySHA256, request.HTTP.BodySHA256)
	return headers, nil
}

func validSHA256Hex(value string) bool {
	value = strings.TrimSpace(value)
	if len(value) != sha256.Size*2 || value != strings.ToLower(value) {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

type ioLimitedReader struct {
	reader    *bufio.Reader
	remaining int64
}

func (r *ioLimitedReader) Read(p []byte) (int, error) {
	if r.remaining <= 0 {
		return 0, errors.New("broker_response_too_large")
	}
	if int64(len(p)) > r.remaining {
		p = p[:r.remaining]
	}
	n, err := r.reader.Read(p)
	r.remaining -= int64(n)
	return n, err
}
func randomBrokerHex(size int) (string, error) {
	raw := make([]byte, size)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}
func copyStringMap(input map[string]string) map[string]string {
	out := make(map[string]string, len(input))
	for key, value := range input {
		out[key] = value
	}
	return out
}
