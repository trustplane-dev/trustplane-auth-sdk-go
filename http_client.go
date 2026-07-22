package trustplane

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

type ProtectedClient struct {
	Profile     SigningProfile
	PrivateKey  ed25519.PrivateKey
	HTTPClient  *http.Client
	PassportTTL time.Duration
	Now         func() time.Time
	Random      io.Reader
}

type PreparedRequest struct {
	Request          *http.Request
	Passport         *IssuedPassport
	TranscriptSHA256 string
	BodySHA256       string
	CanonicalLines   []string
}

func (c *ProtectedClient) Prepare(ctx context.Context, method, pathAndQuery string, body []byte, headers http.Header) (*PreparedRequest, error) {
	if err := c.Profile.ValidateActive(); err != nil {
		return nil, err
	}
	if len(c.PrivateKey) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid_private_key_size")
	}
	target, err := c.Profile.RequestURL(pathAndQuery)
	if err != nil {
		return nil, err
	}
	method = strings.ToUpper(strings.TrimSpace(method))
	if (method == http.MethodGet || method == http.MethodHead) && len(body) != 0 {
		return nil, errors.New("request_body_not_allowed_for_method")
	}
	if !c.Profile.Matches(method, target.EscapedPath()) && !c.Profile.Matches(method, target.Path) {
		return nil, errors.New("request_outside_signing_profile")
	}
	now := time.Now().UTC()
	if c.Now != nil {
		now = c.Now().UTC()
	}
	passport, err := IssuePassport(PassportOptions{
		Issuer: c.Profile.Issuer, Subject: c.Profile.Subject, Audience: c.Profile.Audience,
		TrustDomain: c.Profile.TrustDomain, KeyID: c.Profile.KeyID, PrivateKey: c.PrivateKey,
		TTL: c.PassportTTL, Now: now, Random: c.Random,
	})
	if err != nil {
		return nil, err
	}
	random := c.Random
	if random == nil {
		random = rand.Reader
	}
	nonceRaw := make([]byte, 16)
	if _, err := io.ReadFull(random, nonceRaw); err != nil {
		return nil, err
	}
	nonce := hex.EncodeToString(nonceRaw)
	requestHeaders, err := normalizedHTTPHeaders(headers)
	if err != nil {
		return nil, err
	}
	for _, name := range []string{HeaderAuthorization, HeaderBodySHA256, HeaderNonce, HeaderProof, HeaderTranscriptSHA256} {
		if hasHeader(requestHeaders, name) {
			return nil, errors.New("reserved_trustplane_header")
		}
	}
	requestHeaders.Set(HeaderNonce, nonce)
	proofHeaders := make([]Header, 0, len(requestHeaders))
	covered := make([]string, 0, len(requestHeaders))
	for name, values := range requestHeaders {
		canonicalName := strings.ToLower(strings.TrimSpace(name))
		if canonicalName == "" || len(values) == 0 {
			continue
		}
		proofHeaders = append(proofHeaders, Header{Name: canonicalName, Value: strings.Join(values, ", ")})
		covered = append(covered, canonicalName)
	}
	sort.Strings(covered)
	body = append([]byte(nil), body...)
	signed, err := SignRequest(ProofInput{
		PassportToken: passport.Token, PrivateKey: c.PrivateKey,
		Request: RequestInput{
			Method: method, Scheme: target.Scheme, Authority: target.Host, Path: target.EscapedPath(),
			RawQuery: target.RawQuery, Audience: c.Profile.Audience, RouteID: c.Profile.RouteID,
			ContentEncoding: firstHeader(requestHeaders, "Content-Encoding", "identity"), Body: body,
			Headers: proofHeaders, HeaderAllowList: covered, Nonce: nonce,
		},
	})
	if err != nil {
		return nil, err
	}
	for name, value := range signed.Headers {
		requestHeaders.Set(name, value)
	}
	req, err := http.NewRequestWithContext(ctx, method, target.String(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header = requestHeaders
	return &PreparedRequest{Request: req, Passport: passport, TranscriptSHA256: signed.TranscriptSHA256, BodySHA256: signed.BodySHA256, CanonicalLines: signed.CanonicalLines}, nil
}

func (c *ProtectedClient) Do(ctx context.Context, method, pathAndQuery string, body []byte, headers http.Header) (*http.Response, error) {
	prepared, err := c.Prepare(ctx, method, pathAndQuery, body, headers)
	if err != nil {
		return nil, err
	}
	client := c.HTTPClient
	if client == nil {
		client = &http.Client{}
	} else {
		clone := *client
		client = &clone
	}
	client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }
	return client.Do(prepared.Request)
}

func firstHeader(headers http.Header, name, fallback string) string {
	value := strings.TrimSpace(headers.Get(name))
	if value == "" {
		return fallback
	}
	return value
}

func hasHeader(headers http.Header, wanted string) bool {
	for name := range headers {
		if strings.EqualFold(strings.TrimSpace(name), wanted) {
			return true
		}
	}
	return false
}

func normalizedHTTPHeaders(headers http.Header) (http.Header, error) {
	result := make(http.Header)
	for name, values := range headers {
		name = strings.TrimSpace(name)
		if name == "" {
			return nil, errors.New("invalid_header_name")
		}
		canonical := http.CanonicalHeaderKey(name)
		result[canonical] = append(result[canonical], values...)
	}
	for name, values := range result {
		result.Set(name, strings.Join(values, ", "))
	}
	return result, nil
}

// ResolveProfileURL validates an absolute target against a profile while
// preserving its raw query. It is useful when an application already owns URL
// construction.
func ResolveProfileURL(profile SigningProfile, rawURL string) (*url.URL, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil || !parsed.IsAbs() || parsed.Host == "" || parsed.User != nil || parsed.Fragment != "" || parsed.Opaque != "" {
		return nil, errors.New("invalid_request_url")
	}
	base, err := profile.RequestURL(parsed.RequestURI())
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(base.Scheme, parsed.Scheme) || !strings.EqualFold(base.Host, parsed.Host) {
		return nil, errors.New("request_authority_outside_signing_profile")
	}
	return parsed, nil
}
