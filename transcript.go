package trustplane

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	HeaderAuthorization    = "Authorization"
	HeaderBodySHA256       = "X-TrustPlane-Body-SHA256"
	HeaderNonce            = "X-TrustPlane-Nonce"
	HeaderProof            = "X-TrustPlane-Proof"
	HeaderTranscriptSHA256 = "X-TrustPlane-Transcript-SHA256"

	DefaultAuthorizationType = "Bearer"
	SoftwareKeyBinding       = "software"

	TranscriptV1Version       = "trustplane-transcript-v1"
	TranscriptV1Kind          = "request_transcript"
	TranscriptV1Format        = "trustplane-transcript-v1-lines"
	QueryNormalizationRFC3986 = "rfc3986-sort-keys-values"
	DefaultTimeBucketSeconds  = int64(20)
)

var transcriptV1CoveredFields = []string{
	"method",
	"scheme",
	"authority",
	"path",
	"audience",
	"route_id",
	"content_encoding",
	"query_normalization.algorithm",
	"query_normalization.normalized",
	"query_normalization.sha256",
	"query_sha256",
	"headers.allow_list",
	"headers.selected",
	"body_sha256",
	"passport_jti",
	"nonce",
	"issued_at",
	"time_bucket",
	"key_binding",
}

type Header struct {
	Name  string
	Value string
}

type RequestInput struct {
	Method          string
	Scheme          string
	Authority       string
	Path            string
	RawQuery        string
	Audience        string
	RouteID         string
	ContentEncoding string

	Body       []byte
	BodySHA256 string

	Headers         []Header
	HeaderAllowList []string

	Nonce        string
	IssuedAt     time.Time
	IssuedAtUnix int64
	PassportJTI  string
	KeyBinding   string

	TimeBucketSeconds int64
}

type RequestMaterial struct {
	TranscriptSHA256 string
	BodySHA256       string
	CanonicalLines   []string
}

type transcriptV1 struct {
	Method             string
	Scheme             string
	Authority          string
	Path               string
	Audience           string
	RouteID            string
	ContentEncoding    string
	QueryNormalization queryNormalization
	QuerySHA256        string
	Headers            transcriptHeaders
	BodySHA256         string
	PassportJTI        string
	Nonce              string
	IssuedAt           int64
	TimeBucket         int64
	KeyBinding         string
	CoveredFields      []string
}

type queryNormalization struct {
	Algorithm  string
	Normalized string
	SHA256     string
}

type transcriptHeaders struct {
	AllowList []string
	Selected  []selectedHeader
}

type selectedHeader struct {
	Name        string
	ValueSHA256 string
}

func BuildRequest(input RequestInput) (*RequestMaterial, error) {
	transcript, err := buildTranscript(input)
	if err != nil {
		return nil, err
	}
	lines := canonicalLines(transcript)
	return &RequestMaterial{
		TranscriptSHA256: sha256Hex(strings.Join(lines, "\n")),
		BodySHA256:       transcript.BodySHA256,
		CanonicalLines:   lines,
	}, nil
}

func buildTranscript(input RequestInput) (transcriptV1, error) {
	issuedAt := input.IssuedAtUnix
	if issuedAt == 0 && !input.IssuedAt.IsZero() {
		issuedAt = input.IssuedAt.UTC().Unix()
	}
	bucketSeconds := input.TimeBucketSeconds
	if bucketSeconds == 0 {
		bucketSeconds = DefaultTimeBucketSeconds
	}
	if bucketSeconds < 0 {
		return transcriptV1{}, errors.New("invalid_time_bucket_seconds")
	}

	bodySHA256 := strings.TrimSpace(input.BodySHA256)
	if bodySHA256 == "" {
		bodySHA256 = BodySHA256(input.Body)
	}
	rawQuery := strings.TrimPrefix(strings.TrimSpace(input.RawQuery), "?")
	normalizedQuery, err := normalizeQueryRFC3986SortKeysValues(rawQuery)
	if err != nil {
		return transcriptV1{}, err
	}
	querySHA256 := sha256Hex(normalizedQuery)
	allowList := canonicalAllowList(input.HeaderAllowList)
	selectedHeaders := selectHeaders(input.Headers, allowList)

	transcript := transcriptV1{
		Method:          strings.ToUpper(strings.TrimSpace(input.Method)),
		Scheme:          strings.ToLower(strings.TrimSpace(input.Scheme)),
		Authority:       strings.ToLower(strings.TrimSpace(input.Authority)),
		Path:            strings.TrimSpace(input.Path),
		Audience:        strings.TrimSpace(input.Audience),
		RouteID:         strings.TrimSpace(input.RouteID),
		ContentEncoding: strings.ToLower(strings.TrimSpace(input.ContentEncoding)),
		QueryNormalization: queryNormalization{
			Algorithm:  QueryNormalizationRFC3986,
			Normalized: normalizedQuery,
			SHA256:     querySHA256,
		},
		QuerySHA256: querySHA256,
		Headers: transcriptHeaders{
			AllowList: allowList,
			Selected:  selectedHeaders,
		},
		BodySHA256:    bodySHA256,
		PassportJTI:   strings.TrimSpace(input.PassportJTI),
		Nonce:         strings.TrimSpace(input.Nonce),
		IssuedAt:      issuedAt,
		TimeBucket:    issuedAt / bucketSeconds,
		KeyBinding:    strings.TrimSpace(input.KeyBinding),
		CoveredFields: append([]string(nil), transcriptV1CoveredFields...),
	}
	if transcript.ContentEncoding == "" {
		transcript.ContentEncoding = "identity"
	}
	if err := validateTranscript(transcript); err != nil {
		return transcriptV1{}, err
	}
	return transcript, nil
}

func canonicalLines(transcript transcriptV1) []string {
	return []string{
		"version=" + TranscriptV1Version,
		"method=" + transcript.Method,
		"scheme=" + transcript.Scheme,
		"authority=" + transcript.Authority,
		"path=" + transcript.Path,
		"audience=" + transcript.Audience,
		"route_id=" + transcript.RouteID,
		"content_encoding=" + transcript.ContentEncoding,
		"query_normalization.algorithm=" + transcript.QueryNormalization.Algorithm,
		"query_normalization.normalized=" + transcript.QueryNormalization.Normalized,
		"query_normalization.sha256=" + transcript.QueryNormalization.SHA256,
		"query_sha256=" + transcript.QuerySHA256,
		"headers.allow_list=" + strings.Join(transcript.Headers.AllowList, ","),
		"headers.selected=" + selectedHeaderLine(transcript.Headers.Selected),
		"body_sha256=" + transcript.BodySHA256,
		"passport_jti=" + transcript.PassportJTI,
		"nonce=" + transcript.Nonce,
		"issued_at=" + strconv.FormatInt(transcript.IssuedAt, 10),
		"time_bucket=" + strconv.FormatInt(transcript.TimeBucket, 10),
		"key_binding=" + transcript.KeyBinding,
	}
}

func normalizeQueryRFC3986SortKeysValues(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	type pair struct {
		key   string
		value string
		index int
	}
	parts := strings.Split(raw, "&")
	pairs := make([]pair, 0, len(parts))
	for i, part := range parts {
		keyRaw, valueRaw, _ := strings.Cut(part, "=")
		key, err := url.PathUnescape(keyRaw)
		if err != nil {
			return "", err
		}
		value, err := url.PathUnescape(valueRaw)
		if err != nil {
			return "", err
		}
		pairs = append(pairs, pair{
			key:   encodeRFC3986(key),
			value: encodeRFC3986(value),
			index: i,
		})
	}
	sort.SliceStable(pairs, func(i, j int) bool {
		if pairs[i].key != pairs[j].key {
			return pairs[i].key < pairs[j].key
		}
		if pairs[i].value != pairs[j].value {
			return pairs[i].value < pairs[j].value
		}
		return pairs[i].index < pairs[j].index
	})
	normalized := make([]string, 0, len(pairs))
	for _, pair := range pairs {
		normalized = append(normalized, pair.key+"="+pair.value)
	}
	return strings.Join(normalized, "&"), nil
}

func validateTranscript(transcript transcriptV1) error {
	for name, value := range map[string]string{
		"method":                        transcript.Method,
		"scheme":                        transcript.Scheme,
		"authority":                     transcript.Authority,
		"path":                          transcript.Path,
		"audience":                      transcript.Audience,
		"route_id":                      transcript.RouteID,
		"content_encoding":              transcript.ContentEncoding,
		"query_normalization.algorithm": transcript.QueryNormalization.Algorithm,
		"query_normalization.sha256":    transcript.QueryNormalization.SHA256,
		"query_sha256":                  transcript.QuerySHA256,
		"body_sha256":                   transcript.BodySHA256,
		"passport_jti":                  transcript.PassportJTI,
		"nonce":                         transcript.Nonce,
		"key_binding":                   transcript.KeyBinding,
	} {
		if value == "" {
			return fmt.Errorf("missing_%s", strings.ReplaceAll(name, ".", "_"))
		}
	}
	if transcript.IssuedAt == 0 {
		return errors.New("missing_issued_at")
	}
	if len(transcript.Headers.AllowList) != len(transcript.Headers.Selected) {
		return errors.New("missing_selected_headers")
	}
	return nil
}

func canonicalAllowList(allowList []string) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(allowList))
	for _, name := range allowList {
		name = strings.ToLower(strings.TrimSpace(name))
		if name == "" {
			continue
		}
		if _, ok := seen[name]; ok {
			continue
		}
		seen[name] = struct{}{}
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

func selectHeaders(headers []Header, allowList []string) []selectedHeader {
	rawByName := map[string]string{}
	for _, header := range headers {
		name := strings.ToLower(strings.TrimSpace(header.Name))
		if name == "" {
			continue
		}
		if _, ok := rawByName[name]; ok {
			continue
		}
		rawByName[name] = strings.TrimSpace(header.Value)
	}
	selected := make([]selectedHeader, 0, len(allowList))
	for _, allowed := range allowList {
		value, ok := rawByName[allowed]
		if !ok {
			continue
		}
		selected = append(selected, selectedHeader{
			Name:        allowed,
			ValueSHA256: sha256Hex(value),
		})
	}
	return selected
}

func selectedHeaderLine(headers []selectedHeader) string {
	values := make([]string, 0, len(headers))
	for _, header := range headers {
		values = append(values, header.Name+":"+header.ValueSHA256)
	}
	return strings.Join(values, ",")
}

func encodeRFC3986(value string) string {
	var b strings.Builder
	for i := 0; i < len(value); i++ {
		c := value[i]
		if (c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '-' || c == '.' || c == '_' || c == '~' {
			b.WriteByte(c)
			continue
		}
		_, _ = fmt.Fprintf(&b, "%%%02X", c)
	}
	return b.String()
}

func BodySHA256(body []byte) string {
	return sha256HexBytes(body)
}

func sha256Hex(value string) string {
	return sha256HexBytes([]byte(value))
}

func sha256HexBytes(value []byte) string {
	sum := sha256.Sum256(value)
	return hex.EncodeToString(sum[:])
}
