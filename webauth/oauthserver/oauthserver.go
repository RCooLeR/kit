// Package oauthserver provides bounded protocol primitives for an application's
// pre-registered public OAuth clients. Authorization and persistence remain host-owned.
package oauthserver

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// ErrInvalid indicates an invalid OAuth request or configuration.
var ErrInvalid = errors.New("invalid authorization request")

// MaxQueryBytes bounds encoded authorization and token requests.
const MaxQueryBytes = 4096

// MaxStateBytes bounds the caller-provided OAuth state.
const MaxStateBytes = 512

// MaxScopeBytes bounds the encoded requested scope list.
const MaxScopeBytes = 512

// MaxClients bounds the configured public-client registry.
const MaxClients = 128

var identifier = regexp.MustCompile(`^[A-Za-z0-9._~-]{1,128}$`)
var scopeName = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,64}$`)

// Client describes one pre-registered public client and its exact redirects.
type Client struct {
	ID           string
	Name         string
	RedirectURIs []string
}

// Config contains the immutable authorization-server registry.
type Config struct {
	Issuer            string
	Resource          string
	Clients           []Client
	Scopes            []string
	AllowLoopbackHTTP bool
}

// Server validates OAuth protocol messages against an immutable registry.
type Server struct {
	issuer, resource string
	clients          map[string]Client
	scopes           map[string]bool
	fingerprint      [32]byte
}

func validURL(value string, loopback bool, allowQuery bool) bool {
	u, err := url.Parse(value)
	if len(value) == 0 ||
		len(value) > 1024 ||
		err != nil ||
		u.String() != value ||
		u.User != nil ||
		u.Host == "" ||
		u.Opaque != "" ||
		strings.Contains(value, "#") ||
		u.ForceQuery ||
		(!allowQuery && u.RawQuery != "") {
		return false
	}
	host := u.Hostname()
	if host == "" ||
		host != strings.ToLower(host) ||
		strings.HasSuffix(host, ".") ||
		strings.ContainsAny(u.EscapedPath(), "%") ||
		strings.Contains(u.EscapedPath(), "//") {
		return false
	}
	for _, segment := range strings.Split(u.Path, "/") {
		if segment == "." || segment == ".." {
			return false
		}
	}
	if (u.Scheme == "https" && u.Port() == "443") || (u.Scheme == "http" && u.Port() == "80") {
		return false
	}
	if allowQuery {
		q, err := url.ParseQuery(u.RawQuery)
		if err != nil {
			return false
		}
		for _, key := range []string{"code", "state", "iss", "error", "error_description", "error_uri"} {
			if _, ok := q[key]; ok {
				return false
			}
		}
	}
	ip := net.ParseIP(host)
	isLoopback := host == "localhost" || (ip != nil && ip.IsLoopback())
	if isLoopback && !loopback {
		return false
	}
	if u.Scheme == "https" {
		return true
	}
	if u.Scheme != "http" || !loopback {
		return false
	}
	return isLoopback
}

// New validates and copies a pre-registered public-client configuration.
func New(config Config) (*Server, error) {
	if !validURL(config.Issuer, config.AllowLoopbackHTTP, false) ||
		!validURL(config.Resource, config.AllowLoopbackHTTP, false) ||
		len(config.Clients) == 0 ||
		len(config.Clients) > MaxClients ||
		len(config.Scopes) == 0 ||
		len(config.Scopes) > 16 {
		return nil, ErrInvalid
	}
	s := &Server{issuer: config.Issuer, resource: config.Resource, clients: make(map[string]Client), scopes: make(map[string]bool)}
	for _, scope := range config.Scopes {
		if !scopeName.MatchString(scope) || s.scopes[scope] {
			return nil, ErrInvalid
		}
		s.scopes[scope] = true
	}
	for _, c := range config.Clients {
		if !identifier.MatchString(c.ID) ||
			len(c.Name) == 0 ||
			len(c.Name) > 128 ||
			!utf8.ValidString(c.Name) ||
			strings.ContainsFunc(c.Name, unicode.IsControl) ||
			len(c.RedirectURIs) == 0 ||
			len(c.RedirectURIs) > 16 {
			return nil, ErrInvalid
		}
		if _, ok := s.clients[c.ID]; ok {
			return nil, ErrInvalid
		}
		seen := map[string]bool{}
		for _, uri := range c.RedirectURIs {
			if len(uri) > 1024 || !validURL(uri, config.AllowLoopbackHTTP, true) || seen[uri] {
				return nil, ErrInvalid
			}
			seen[uri] = true
		}
		c.RedirectURIs = slices.Clone(c.RedirectURIs)
		s.clients[c.ID] = c
	}

	normalized := struct {
		Issuer, Resource string
		Clients          []Client
		Scopes           []string
	}{Issuer: config.Issuer, Resource: config.Resource, Scopes: slices.Clone(config.Scopes)}
	slices.Sort(normalized.Scopes)
	for _, c := range s.clients {
		c.RedirectURIs = slices.Clone(c.RedirectURIs)
		slices.Sort(c.RedirectURIs)
		normalized.Clients = append(normalized.Clients, c)
	}
	slices.SortFunc(normalized.Clients, func(a, b Client) int { return strings.Compare(a.ID, b.ID) })
	data, err := json.Marshal(normalized)
	if err != nil {
		return nil, ErrInvalid
	}
	s.fingerprint = sha256.Sum256(data)
	return s, nil
}

// Fingerprint changes whenever the configured issuer, resource, clients or scope set changes.
func (s *Server) Fingerprint() [32]byte { return s.fingerprint }

// AuthorizationRequest contains a validated authorization request.
type AuthorizationRequest struct {
	ClientID, ClientName, RedirectURI, Resource, Challenge, State string
	HasState                                                      bool
	Scopes                                                        []string
}

// TokenRequest contains a validated authorization-code exchange request.
type TokenRequest struct{ ClientID, RedirectURI, Resource, Code, Verifier string }

func one(values url.Values, key string, required bool) (string, error) {
	v, ok := values[key]
	if !ok {
		if required {
			return "", ErrInvalid
		}
		return "", nil
	}
	if len(v) != 1 || (required && v[0] == "") {
		return "", ErrInvalid
	}
	return v[0], nil
}
func parse(raw string) (url.Values, error) {
	if len(raw) > MaxQueryBytes {
		return nil, ErrInvalid
	}
	v, e := url.ParseQuery(raw)
	if e != nil {
		return nil, ErrInvalid
	}
	for _, values := range v {
		if len(values) != 1 {
			return nil, ErrInvalid
		}
	}
	return v, nil
}
func validState(value string) bool {
	for _, c := range value {
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}

// Authorization validates an encoded authorization request against the registry.
func (s *Server) Authorization(raw string) (AuthorizationRequest, error) {
	var a AuthorizationRequest
	v, err := parse(raw)
	if err != nil {
		return a, err
	}
	allowed := map[string]bool{
		"response_type": true, "client_id": true, "redirect_uri": true, "resource": true,
		"scope": true, "state": true, "code_challenge": true, "code_challenge_method": true,
	}
	for k := range v {
		if !allowed[k] {
			return a, ErrInvalid
		}
	}
	typ, _ := one(v, "response_type", true)
	a.ClientID, _ = one(v, "client_id", true)
	a.RedirectURI, _ = one(v, "redirect_uri", true)
	a.Resource, _ = one(v, "resource", true)
	rawScopes, _ := one(v, "scope", true)
	a.Challenge, _ = one(v, "code_challenge", true)
	method, _ := one(v, "code_challenge_method", true)
	a.State, _ = one(v, "state", false)
	_, a.HasState = v["state"]
	c, ok := s.clients[a.ClientID]
	if typ != "code" ||
		!ok ||
		!slices.Contains(c.RedirectURIs, a.RedirectURI) ||
		a.Resource != s.resource ||
		method != "S256" ||
		len(a.State) > MaxStateBytes ||
		!validState(a.State) ||
		len(rawScopes) > MaxScopeBytes ||
		len(a.Challenge) != 43 {
		return AuthorizationRequest{}, ErrInvalid
	}
	decoded, e := base64.RawURLEncoding.Strict().DecodeString(a.Challenge)
	if e != nil || len(decoded) != sha256.Size || base64.RawURLEncoding.EncodeToString(decoded) != a.Challenge {
		return AuthorizationRequest{}, ErrInvalid
	}
	parts := strings.Split(rawScopes, " ")
	seen := map[string]bool{}
	for _, scope := range parts {
		if !s.scopes[scope] || seen[scope] {
			return AuthorizationRequest{}, ErrInvalid
		}
		seen[scope] = true
	}
	a.Scopes = parts
	a.ClientName = c.Name
	return a, nil
}

// Token validates an encoded token request against the registry.
func (s *Server) Token(raw string) (TokenRequest, error) {
	var t TokenRequest
	v, err := parse(raw)
	if err != nil {
		return t, err
	}
	allowed := map[string]bool{
		"grant_type": true, "client_id": true, "redirect_uri": true,
		"resource": true, "code": true, "code_verifier": true,
	}
	for k := range v {
		if !allowed[k] {
			return t, ErrInvalid
		}
	}
	grant, _ := one(v, "grant_type", true)
	t.ClientID, _ = one(v, "client_id", true)
	t.RedirectURI, _ = one(v, "redirect_uri", true)
	t.Resource, _ = one(v, "resource", true)
	t.Code, _ = one(v, "code", true)
	t.Verifier, _ = one(v, "code_verifier", true)
	c, ok := s.clients[t.ClientID]
	if grant != "authorization_code" ||
		!ok ||
		!slices.Contains(c.RedirectURIs, t.RedirectURI) ||
		t.Resource != s.resource ||
		!validSecret(t.Code) ||
		!validVerifier(t.Verifier) {
		return TokenRequest{}, ErrInvalid
	}
	return t, nil
}
func validSecret(value string) bool {
	raw, e := base64.RawURLEncoding.Strict().DecodeString(value)
	return e == nil && len(raw) == 32 && base64.RawURLEncoding.EncodeToString(raw) == value
}
func validVerifier(value string) bool {
	if len(value) < 43 || len(value) > 128 {
		return false
	}
	for _, c := range value {
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') &&
			(c < '0' || c > '9') && !strings.ContainsRune("-._~", c) {
			return false
		}
	}
	return true
}

// PKCEChallenge derives the canonical S256 challenge without persisting a verifier.
func PKCEChallenge(verifier string) (string, error) {
	if !validVerifier(verifier) {
		return "", ErrInvalid
	}
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

// VerifyPKCE compares an S256 challenge with its verifier in constant time.
func VerifyPKCE(challenge, verifier string) bool {
	if !validVerifier(verifier) {
		return false
	}
	sum := sha256.Sum256([]byte(verifier))
	got := base64.RawURLEncoding.EncodeToString(sum[:])
	return len(challenge) == len(got) && subtle.ConstantTimeCompare([]byte(challenge), []byte(got)) == 1
}

// NewSecret generates an opaque secret and its SHA-256 digest.
func NewSecret(source io.Reader) (string, [32]byte, error) {
	if source == nil {
		source = rand.Reader
	}
	var raw [32]byte
	if _, err := io.ReadFull(source, raw[:]); err != nil {
		return "", [32]byte{}, err
	}
	secret := base64.RawURLEncoding.EncodeToString(raw[:])
	return secret, sha256.Sum256([]byte(secret)), nil
}

// DigestSecret validates an opaque secret and returns its SHA-256 digest.
func DigestSecret(secret string) ([32]byte, error) {
	if !validSecret(secret) {
		return [32]byte{}, ErrInvalid
	}
	return sha256.Sum256([]byte(secret)), nil
}

// AuthorizationServerMetadata advertises only the implemented public-client flow.
type AuthorizationServerMetadata struct {
	Issuer                                        string   `json:"issuer"`
	AuthorizationEndpoint                         string   `json:"authorization_endpoint"`
	TokenEndpoint                                 string   `json:"token_endpoint"`
	ResponseTypesSupported                        []string `json:"response_types_supported"`
	GrantTypesSupported                           []string `json:"grant_types_supported"`
	TokenEndpointAuthMethodsSupported             []string `json:"token_endpoint_auth_methods_supported"`
	CodeChallengeMethodsSupported                 []string `json:"code_challenge_methods_supported"`
	AuthorizationResponseIssuerParameterSupported bool     `json:"authorization_response_iss_parameter_supported"`
}

// ProtectedResourceMetadata advertises this exact resource and its issuer.
type ProtectedResourceMetadata struct {
	Resource               string   `json:"resource"`
	AuthorizationServers   []string `json:"authorization_servers"`
	ScopesSupported        []string `json:"scopes_supported"`
	BearerMethodsSupported []string `json:"bearer_methods_supported"`
}

// Metadata returns the authorization-server and protected-resource metadata.
func (s *Server) Metadata() (AuthorizationServerMetadata, ProtectedResourceMetadata) {
	issuer := strings.TrimSuffix(s.issuer, "/")
	scopes := make([]string, 0, len(s.scopes))
	for scope := range s.scopes {
		scopes = append(scopes, scope)
	}
	slices.Sort(scopes)
	return AuthorizationServerMetadata{
		Issuer: s.issuer, AuthorizationEndpoint: issuer + "/authorize", TokenEndpoint: issuer + "/token",
		ResponseTypesSupported: []string{"code"}, GrantTypesSupported: []string{"authorization_code"},
		TokenEndpointAuthMethodsSupported: []string{"none"}, CodeChallengeMethodsSupported: []string{"S256"},
		AuthorizationResponseIssuerParameterSupported: true,
	}, ProtectedResourceMetadata{
		Resource: s.resource, AuthorizationServers: []string{s.issuer},
		ScopesSupported: scopes, BearerMethodsSupported: []string{"header"},
	}
}

// AuthorizationResponse builds a redirect only for a still-registered exact client and URI.
// code is a newly issued authorization code; denial must be requested explicitly.
func (s *Server) AuthorizationResponse(a AuthorizationRequest, code string, denied bool) (string, error) {
	client, ok := s.clients[a.ClientID]
	if !ok ||
		!slices.Contains(client.RedirectURIs, a.RedirectURI) ||
		a.Resource != s.resource ||
		len(a.State) > MaxStateBytes ||
		!validState(a.State) ||
		(!denied && !validSecret(code)) ||
		(denied && code != "") {
		return "", ErrInvalid
	}
	target, err := url.Parse(a.RedirectURI)
	if err != nil {
		return "", ErrInvalid
	}
	q, err := url.ParseQuery(target.RawQuery)
	if err != nil {
		return "", ErrInvalid
	}
	if denied {
		q.Set("error", "access_denied")
	} else {
		q.Set("code", code)
	}
	if a.HasState {
		q.Set("state", a.State)
	}
	q.Set("iss", s.issuer)
	target.RawQuery = q.Encode()
	return target.String(), nil
}

// Client returns a detached copy of a configured public client's metadata.
func (s *Server) Client(id string) (Client, bool) {
	c, ok := s.clients[id]
	if ok {
		c.RedirectURIs = slices.Clone(c.RedirectURIs)
	}
	return c, ok
}
