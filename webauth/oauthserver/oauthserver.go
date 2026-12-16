// Package oauthserver provides bounded protocol primitives for an application's
// public OAuth clients. Authorization and persistence remain host-owned.
package oauthserver

import (
	"context"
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
	"strconv"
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

// MaxScopes bounds the configured scope set.
const MaxScopes = 32

// MaxClientIDBytes bounds a client identifier, including a client ID metadata
// document URL.
const MaxClientIDBytes = 1024

var identifier = regexp.MustCompile(`^[A-Za-z0-9._~-]{1,128}$`)
var scopeName = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,64}$`)

// Client describes one public client and its redirects.
type Client struct {
	ID           string
	Name         string
	RedirectURIs []string
	// Native marks an installed application (RFC 8252). Its loopback redirect
	// URIs match any port with the same scheme, host, path and query, as RFC
	// 8252 section 7.3 requires, and are accepted without AllowLoopbackHTTP.
	Native bool
}

// Config contains the authorization-server registry.
type Config struct {
	Issuer            string
	Resource          string
	Clients           []Client
	Scopes            []string
	AllowLoopbackHTTP bool
	// ResolveClient finds a client that is not in Clients, such as one named
	// by a client ID metadata document URL. It returns an error wrapping
	// ErrInvalid for an unknown or refused client; any other error means the
	// client could not be looked up now and is returned to the caller as is.
	// A resolved client is validated like a configured one on every use. The
	// resolver is not part of the fingerprint: the host owns its policy.
	ResolveClient func(ctx context.Context, id string) (Client, error)
	// RefreshTokens accepts and advertises the refresh_token grant.
	RefreshTokens bool
	// ClientIDMetadataDocuments advertises client ID metadata document
	// support. Fetching documents stays with the host's ResolveClient.
	ClientIDMetadataDocuments bool
}

// Server validates OAuth protocol messages against its registry.
type Server struct {
	issuer, resource string
	clients          map[string]Client
	scopes           map[string]bool
	resolve          func(context.Context, string) (Client, error)
	loopback         bool
	refresh          bool
	documents        bool
	fingerprint      [32]byte
}

func validURL(value string, loopback bool, allowQuery bool) bool {
	u := parseURL(value, loopback, allowQuery)
	if u == nil {
		return false
	}
	if u.Scheme == "https" {
		return u.Port() != "443"
	}
	return u.Port() != "80"
}

func parseURL(value string, loopback bool, allowQuery bool) *url.URL {
	if value == "" || len(value) > 1024 {
		return nil
	}
	u, err := url.Parse(value)
	if err != nil ||
		u.String() != value ||
		u.User != nil ||
		u.Host == "" ||
		u.Opaque != "" ||
		strings.Contains(value, "#") ||
		u.ForceQuery ||
		(!allowQuery && u.RawQuery != "") {
		return nil
	}
	host := u.Hostname()
	if host == "" ||
		host != strings.ToLower(host) ||
		strings.HasSuffix(host, ".") ||
		strings.ContainsAny(u.EscapedPath(), "%") ||
		strings.Contains(u.EscapedPath(), "//") {
		return nil
	}
	for _, segment := range strings.Split(u.Path, "/") {
		if segment == "." || segment == ".." {
			return nil
		}
	}
	if port := u.Port(); port != "" {
		if number, err := strconv.ParseUint(port, 10, 16); err != nil || number == 0 {
			return nil
		}
	} else if strings.HasSuffix(u.Host, ":") {
		return nil
	}
	if allowQuery {
		q, err := url.ParseQuery(u.RawQuery)
		if err != nil {
			return nil
		}
		for _, key := range []string{"code", "state", "iss", "error", "error_description", "error_uri"} {
			if _, ok := q[key]; ok {
				return nil
			}
		}
	}
	isLoopback := loopbackHost(host)
	if isLoopback && !loopback {
		return nil
	}
	if u.Scheme == "https" || (u.Scheme == "http" && isLoopback) {
		return u
	}
	return nil
}

func loopbackHost(host string) bool {
	ip := net.ParseIP(host)
	return host == "localhost" || (ip != nil && ip.IsLoopback())
}

// nativeLoopback reports whether value is a loopback http redirect URI, and
// returns it with any port removed.
func nativeLoopback(value string) (string, bool) {
	u := parseURL(value, true, true)
	if u == nil || u.Scheme != "http" {
		return "", false
	}
	host := u.Hostname()
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	u.Host = host
	return u.String(), true
}

// RedirectAllowed reports whether uri is one of the client's redirect URIs:
// exactly, or for a native client a registered loopback URI on any port.
func (c Client) RedirectAllowed(uri string) bool {
	if slices.Contains(c.RedirectURIs, uri) {
		return true
	}
	if !c.Native {
		return false
	}
	requested, ok := nativeLoopback(uri)
	if !ok {
		return false
	}
	for _, registered := range c.RedirectURIs {
		if base, ok := nativeLoopback(registered); ok && base == requested {
			return true
		}
	}
	return false
}

func validClientID(id string) bool {
	return identifier.MatchString(id) || IsClientIDMetadataURL(id)
}

func validClient(c Client, loopback bool, resolved bool) bool {
	if (resolved && !validClientID(c.ID)) || (!resolved && !identifier.MatchString(c.ID)) ||
		len(c.Name) == 0 ||
		len(c.Name) > 128 ||
		!utf8.ValidString(c.Name) ||
		strings.ContainsFunc(c.Name, unicode.IsControl) ||
		len(c.RedirectURIs) == 0 ||
		len(c.RedirectURIs) > 16 {
		return false
	}
	seen := map[string]bool{}
	for _, uri := range c.RedirectURIs {
		_, native := nativeLoopback(uri)
		allowed := validURL(uri, loopback, true) || (c.Native && native)
		if len(uri) > 1024 || seen[uri] || !allowed {
			return false
		}
		seen[uri] = true
	}
	return true
}

// New validates and copies a public-client configuration.
func New(config Config) (*Server, error) {
	if !validURL(config.Issuer, config.AllowLoopbackHTTP, false) ||
		!validURL(config.Resource, config.AllowLoopbackHTTP, false) ||
		(len(config.Clients) == 0 && config.ResolveClient == nil) ||
		len(config.Clients) > MaxClients ||
		len(config.Scopes) == 0 ||
		len(config.Scopes) > MaxScopes {
		return nil, ErrInvalid
	}
	s := &Server{issuer: config.Issuer, resource: config.Resource, clients: make(map[string]Client), scopes: make(map[string]bool),
		resolve: config.ResolveClient, loopback: config.AllowLoopbackHTTP, refresh: config.RefreshTokens,
		documents: config.ClientIDMetadataDocuments}
	for _, scope := range config.Scopes {
		if !scopeName.MatchString(scope) || s.scopes[scope] {
			return nil, ErrInvalid
		}
		s.scopes[scope] = true
	}
	for _, c := range config.Clients {
		if !validClient(c, config.AllowLoopbackHTTP, false) {
			return nil, ErrInvalid
		}
		if _, ok := s.clients[c.ID]; ok {
			return nil, ErrInvalid
		}
		c.RedirectURIs = slices.Clone(c.RedirectURIs)
		s.clients[c.ID] = c
	}

	// Fields added later are omitted while unset, so an existing registry
	// keeps its fingerprint.
	type client struct {
		ID           string
		Name         string
		RedirectURIs []string
		Native       bool `json:",omitempty"`
	}
	normalized := struct {
		Issuer, Resource          string
		Clients                   []client
		Scopes                    []string
		RefreshTokens             bool `json:",omitempty"`
		ClientIDMetadataDocuments bool `json:",omitempty"`
	}{Issuer: config.Issuer, Resource: config.Resource, Scopes: slices.Clone(config.Scopes),
		RefreshTokens: config.RefreshTokens, ClientIDMetadataDocuments: config.ClientIDMetadataDocuments}
	slices.Sort(normalized.Scopes)
	for _, c := range s.clients {
		uris := slices.Clone(c.RedirectURIs)
		slices.Sort(uris)
		normalized.Clients = append(normalized.Clients, client{ID: c.ID, Name: c.Name, RedirectURIs: uris, Native: c.Native})
	}
	slices.SortFunc(normalized.Clients, func(a, b client) int { return strings.Compare(a.ID, b.ID) })
	data, err := json.Marshal(normalized)
	if err != nil {
		return nil, ErrInvalid
	}
	s.fingerprint = sha256.Sum256(data)
	return s, nil
}

// Fingerprint changes whenever the configured issuer, resource, clients, scope
// set or grant support changes.
func (s *Server) Fingerprint() [32]byte { return s.fingerprint }

// lookup finds a configured client, then asks the resolver.
func (s *Server) lookup(ctx context.Context, id string) (Client, error) {
	if c, ok := s.clients[id]; ok {
		return c, nil
	}
	if s.resolve == nil || !validClientID(id) {
		return Client{}, ErrInvalid
	}
	c, err := s.resolve(ctx, id)
	if err != nil {
		// Any other resolver error is passed through, so the host can tell a
		// refused client from one it could not look up right now.
		return Client{}, err
	}
	if c.ID != id || !validClient(c, s.loopback, true) {
		return Client{}, ErrInvalid
	}
	c.RedirectURIs = slices.Clone(c.RedirectURIs)
	return c, nil
}

// AuthorizationRequest contains a validated authorization request.
type AuthorizationRequest struct {
	ClientID, ClientName, RedirectURI, Resource, Challenge, State string
	HasState                                                      bool
	Native                                                        bool
	Scopes                                                        []string
}

// TokenRequest contains a validated token request. GrantType is
// "authorization_code" (Code, Verifier and RedirectURI are set) or
// "refresh_token" (RefreshToken is set; Scopes names a requested narrowing).
type TokenRequest struct {
	GrantType                       string
	ClientID, RedirectURI, Resource string
	Code, Verifier, RefreshToken    string
	Scopes                          []string
}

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

func (s *Server) parseScopes(raw string) ([]string, bool) {
	if len(raw) > MaxScopeBytes {
		return nil, false
	}
	parts := strings.Split(raw, " ")
	seen := map[string]bool{}
	for _, scope := range parts {
		if !s.scopes[scope] || seen[scope] {
			return nil, false
		}
		seen[scope] = true
	}
	return parts, true
}

// Authorization validates an encoded authorization request against the
// configured clients. Use AuthorizationContext when a resolver is configured.
func (s *Server) Authorization(raw string) (AuthorizationRequest, error) {
	return s.AuthorizationContext(context.Background(), raw)
}

// AuthorizationContext validates an encoded authorization request against
// the configured clients and the resolver.
func (s *Server) AuthorizationContext(ctx context.Context, raw string) (AuthorizationRequest, error) {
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
	if typ != "code" ||
		a.Resource != s.resource ||
		method != "S256" ||
		len(a.State) > MaxStateBytes ||
		!validState(a.State) ||
		len(a.Challenge) != 43 {
		return AuthorizationRequest{}, ErrInvalid
	}
	decoded, e := base64.RawURLEncoding.Strict().DecodeString(a.Challenge)
	if e != nil || len(decoded) != sha256.Size || base64.RawURLEncoding.EncodeToString(decoded) != a.Challenge {
		return AuthorizationRequest{}, ErrInvalid
	}
	scopes, ok := s.parseScopes(rawScopes)
	if !ok {
		return AuthorizationRequest{}, ErrInvalid
	}
	c, err := s.lookup(ctx, a.ClientID)
	if err != nil {
		return AuthorizationRequest{}, err
	}
	if !c.RedirectAllowed(a.RedirectURI) {
		return AuthorizationRequest{}, ErrInvalid
	}
	a.Scopes = scopes
	a.ClientName = c.Name
	a.Native = c.Native
	return a, nil
}

// Token validates an encoded token request against the configured clients.
// Use TokenContext when a resolver is configured.
func (s *Server) Token(raw string) (TokenRequest, error) {
	return s.TokenContext(context.Background(), raw)
}

// TokenContext validates an encoded token request against the configured
// clients or resolver. An authorization-code request must name one of the
// client's redirect URIs. The host must check that the grant belongs to the client.
func (s *Server) TokenContext(ctx context.Context, raw string) (TokenRequest, error) {
	var t TokenRequest
	v, err := parse(raw)
	if err != nil {
		return t, err
	}
	grant, _ := one(v, "grant_type", true)
	switch grant {
	case "authorization_code":
		return s.codeToken(ctx, v)
	case "refresh_token":
		if s.refresh {
			return s.refreshToken(ctx, v)
		}
	}
	return t, ErrInvalid
}

func (s *Server) codeToken(ctx context.Context, v url.Values) (TokenRequest, error) {
	t := TokenRequest{GrantType: "authorization_code"}
	allowed := map[string]bool{
		"grant_type": true, "client_id": true, "redirect_uri": true,
		"resource": true, "code": true, "code_verifier": true,
	}
	for k := range v {
		if !allowed[k] {
			return TokenRequest{}, ErrInvalid
		}
	}
	t.ClientID, _ = one(v, "client_id", true)
	t.RedirectURI, _ = one(v, "redirect_uri", true)
	t.Resource, _ = one(v, "resource", true)
	t.Code, _ = one(v, "code", true)
	t.Verifier, _ = one(v, "code_verifier", true)
	if t.Resource != s.resource || !validSecret(t.Code) || !validVerifier(t.Verifier) {
		return TokenRequest{}, ErrInvalid
	}
	c, err := s.lookup(ctx, t.ClientID)
	if err != nil {
		return TokenRequest{}, err
	}
	if !c.RedirectAllowed(t.RedirectURI) {
		return TokenRequest{}, ErrInvalid
	}
	return t, nil
}

func (s *Server) refreshToken(ctx context.Context, v url.Values) (TokenRequest, error) {
	t := TokenRequest{GrantType: "refresh_token"}
	allowed := map[string]bool{"grant_type": true, "client_id": true, "refresh_token": true, "resource": true, "scope": true}
	for k := range v {
		if !allowed[k] {
			return TokenRequest{}, ErrInvalid
		}
	}
	t.ClientID, _ = one(v, "client_id", true)
	t.RefreshToken, _ = one(v, "refresh_token", true)
	if resource, ok := v["resource"]; ok && resource[0] != s.resource {
		return TokenRequest{}, ErrInvalid
	}
	t.Resource = s.resource
	if !validSecret(t.RefreshToken) {
		return TokenRequest{}, ErrInvalid
	}
	if rawScopes, ok := v["scope"]; ok {
		scopes, valid := s.parseScopes(rawScopes[0])
		if !valid {
			return TokenRequest{}, ErrInvalid
		}
		t.Scopes = scopes
	}
	if _, err := s.lookup(ctx, t.ClientID); err != nil {
		return TokenRequest{}, err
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
	ClientIDMetadataDocumentSupported             bool     `json:"client_id_metadata_document_supported,omitempty"`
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
	grants := []string{"authorization_code"}
	if s.refresh {
		grants = append(grants, "refresh_token")
	}
	return AuthorizationServerMetadata{
		Issuer: s.issuer, AuthorizationEndpoint: issuer + "/authorize", TokenEndpoint: issuer + "/token",
		ResponseTypesSupported: []string{"code"}, GrantTypesSupported: grants,
		TokenEndpointAuthMethodsSupported: []string{"none"}, CodeChallengeMethodsSupported: []string{"S256"},
		AuthorizationResponseIssuerParameterSupported: true,
		ClientIDMetadataDocumentSupported:             s.documents,
	}, ProtectedResourceMetadata{
		Resource: s.resource, AuthorizationServers: []string{s.issuer},
		ScopesSupported: scopes, BearerMethodsSupported: []string{"header"},
	}
}

// AuthorizationResponse builds a redirect only for a still-registered exact
// client and URI. Use AuthorizationResponseContext when a resolver is
// configured. code is a newly issued authorization code; denial must be
// requested explicitly.
func (s *Server) AuthorizationResponse(a AuthorizationRequest, code string, denied bool) (string, error) {
	return s.AuthorizationResponseContext(context.Background(), a, code, denied)
}

// AuthorizationResponseContext builds a redirect only for a client the
// registry or resolver still knows, and one of its redirect URIs.
func (s *Server) AuthorizationResponseContext(ctx context.Context, a AuthorizationRequest, code string, denied bool) (string, error) {
	if a.Resource != s.resource ||
		len(a.State) > MaxStateBytes ||
		!validState(a.State) ||
		(!denied && !validSecret(code)) ||
		(denied && code != "") {
		return "", ErrInvalid
	}
	client, err := s.lookup(ctx, a.ClientID)
	if err != nil {
		return "", err
	}
	if !client.RedirectAllowed(a.RedirectURI) {
		return "", ErrInvalid
	}
	target, err := url.Parse(a.RedirectURI)
	if err != nil {
		return "", ErrInvalid
	}
	q := url.Values{"iss": {s.issuer}}
	if denied {
		q.Set("error", "access_denied")
	} else {
		q.Set("code", code)
	}
	if a.HasState {
		q.Set("state", a.State)
	}
	if target.RawQuery != "" {
		target.RawQuery += "&"
	}
	target.RawQuery += q.Encode()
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
