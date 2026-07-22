package trustplane

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// SigningProfile is the safe, read-only profile returned by a current Control
// key-grant signing-profile endpoint. It intentionally has no secret fields.
type SigningProfile struct {
	State                      string `json:"state"`
	Reason                     string `json:"reason"`
	KeyOrigin                  string `json:"key_origin"`
	KeyExpiresAt               string `json:"key_expires_at,omitempty"`
	RuntimeActivationStatus    string `json:"runtime_activation_status,omitempty"`
	TargetDistributionTargetID string `json:"target_distribution_target_id,omitempty"`
	AuthSiteURL                string `json:"auth_site_url,omitempty"`
	RequestBaseURL             string `json:"request_base_url,omitempty"`
	EnvironmentID              string `json:"environment_id"`
	ClientID                   string `json:"client_id"`
	ClientKeyID                string `json:"client_key_id"`
	KeyID                      string `json:"kid"`
	Subject                    string `json:"subject"`
	TrustDomain                string `json:"trust_domain"`
	Issuer                     string `json:"issuer"`
	RouteGrantID               string `json:"route_grant_id"`
	APIID                      string `json:"api_id"`
	AuthoringRouteID           string `json:"authoring_route_id"`
	CanonicalRouteID           string `json:"canonical_route_id"`
	RouteID                    string `json:"route_id"`
	RouteMatchType             string `json:"route_match_type"`
	RoutePath                  string `json:"route_path"`
	Method                     string `json:"method"`
	Audience                   string `json:"audience"`
	TargetConfigurationVersion uint64 `json:"target_configuration_version,omitempty"`
	SampleSignCommandTemplate  string `json:"sample_sign_command_template,omitempty"`
	SampleCurlCommandTemplate  string `json:"sample_curl_smoke_command_template,omitempty"`
}

func (p SigningProfile) ValidateActive() error {
	if p.State != "active" {
		if strings.TrimSpace(p.Reason) != "" {
			return fmt.Errorf("signing_profile_unavailable: %s", p.Reason)
		}
		return errors.New("signing_profile_unavailable")
	}
	for name, value := range map[string]string{
		"kid": p.KeyID, "subject": p.Subject, "trust_domain": p.TrustDomain,
		"issuer": p.Issuer, "route_id": p.RouteID, "route_path": p.RoutePath,
		"method": p.Method, "audience": p.Audience,
	} {
		if strings.TrimSpace(value) == "" {
			return fmt.Errorf("signing_profile_missing_%s", name)
		}
	}
	if p.CanonicalRouteID != "" && p.CanonicalRouteID != p.RouteID {
		return errors.New("signing_profile_route_id_mismatch")
	}
	if p.RouteMatchType != "Exact" && p.RouteMatchType != "PathPrefix" {
		return errors.New("signing_profile_invalid_route_match_type")
	}
	return nil
}

func (p SigningProfile) RequestURL(pathAndQuery string) (*url.URL, error) {
	if err := p.ValidateActive(); err != nil {
		return nil, err
	}
	base := strings.TrimSpace(p.RequestBaseURL)
	if base == "" {
		base = strings.TrimSpace(p.AuthSiteURL)
	}
	if base == "" {
		return nil, errors.New("signing_profile_missing_request_base_url")
	}
	parsed, err := url.Parse(base)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.Opaque != "" {
		return nil, errors.New("signing_profile_invalid_request_base_url")
	}
	if parsed.Scheme != "https" && parsed.Scheme != "http" {
		return nil, errors.New("signing_profile_invalid_request_scheme")
	}
	if pathAndQuery == "" {
		pathAndQuery = p.RoutePath
	} else if strings.HasPrefix(pathAndQuery, "?") {
		pathAndQuery = p.RoutePath + pathAndQuery
	}
	reference, err := url.Parse(pathAndQuery)
	if err != nil || reference.IsAbs() || reference.Host != "" || reference.Fragment != "" {
		return nil, errors.New("invalid_request_path")
	}
	if err := validateConcreteRequestPath(reference.Path, reference.EscapedPath()); err != nil {
		return nil, err
	}
	parsed.Path, parsed.RawPath, parsed.RawQuery = reference.Path, reference.RawPath, reference.RawQuery
	return parsed, nil
}

func (p SigningProfile) Matches(method, path string) bool {
	if strings.ToUpper(strings.TrimSpace(method)) != strings.ToUpper(strings.TrimSpace(p.Method)) {
		return false
	}
	template := strings.TrimSpace(p.RoutePath)
	path = strings.TrimSpace(path)
	if p.RouteMatchType == "PathPrefix" {
		if template == "/" {
			return strings.HasPrefix(path, "/")
		}
		template = strings.TrimRight(template, "/")
		return path == template || strings.HasPrefix(path, template+"/")
	}
	if !strings.Contains(template, "{") {
		return path == template
	}
	templateParts, pathParts := strings.Split(strings.Trim(template, "/"), "/"), strings.Split(strings.Trim(path, "/"), "/")
	if len(templateParts) != len(pathParts) {
		return false
	}
	for i := range templateParts {
		part := templateParts[i]
		if strings.HasPrefix(part, "{") && strings.HasSuffix(part, "}") && len(part) > 2 {
			if pathParts[i] == "" {
				return false
			}
			continue
		}
		if part != pathParts[i] {
			return false
		}
	}
	return true
}

// validateConcreteRequestPath mirrors Auth's request-route safety boundary so
// a caller fails before it emits a proof the runtime must reject.
func validateConcreteRequestPath(path, rawPath string) error {
	if path == "" || rawPath == "" || !strings.HasPrefix(path, "/") || !strings.HasPrefix(rawPath, "/") {
		return errors.New("unsafe_request_path")
	}
	if path != "/" && (strings.HasSuffix(path, "/") || strings.HasSuffix(rawPath, "/")) {
		return errors.New("unsafe_request_path")
	}
	if strings.Contains(path, "//") || strings.Contains(rawPath, "//") || strings.Contains(path, "\\") || strings.Contains(rawPath, "\\") || strings.Contains(rawPath, "%") {
		return errors.New("unsafe_request_path")
	}
	for _, segment := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		if segment == "." || segment == ".." || strings.ContainsAny(segment, "{}") {
			return errors.New("unsafe_request_path")
		}
	}
	return nil
}
