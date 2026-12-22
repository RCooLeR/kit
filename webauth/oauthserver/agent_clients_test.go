package oauthserver

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
)

const documentURL = "https://agent.example.test/oauth/client.json"

func challengeFor(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func authorizeQuery(client, redirect string) url.Values {
	return url.Values{"response_type": {"code"}, "client_id": {client}, "redirect_uri": {redirect}, "resource": {"https://desk.example.test/mcp"},
		"scope": {"content seo"}, "code_challenge": {challengeFor(strings.Repeat("v", 43))}, "code_challenge_method": {"S256"}}
}

func TestExistingRegistryKeepsItsFingerprint(t *testing.T) {
	s, err := New(Config{Issuer: "https://desk.example.test/oauth", Resource: "https://desk.example.test/mcp", Clients: []Client{{ID: "desktop", Name: "Desktop", RedirectURIs: []string{"https://client.example.test/callback?keep=1"}}}, Scopes: []string{"article:text", "article:seo"}})
	if err != nil {
		t.Fatal(err)
	}
	if f := s.Fingerprint(); hex.EncodeToString(f[:]) != "26f51cf71fac2e5920769924e7dee3d7d824e5f1aee62c8879e31e2e0907a422" {
		t.Fatal("an unchanged registry got a new fingerprint")
	}
	refreshing, err := New(Config{Issuer: "https://desk.example.test/oauth", Resource: "https://desk.example.test/mcp", Clients: []Client{{ID: "desktop", Name: "Desktop", RedirectURIs: []string{"https://client.example.test/callback?keep=1"}}}, Scopes: []string{"article:text", "article:seo"}, RefreshTokens: true})
	if err != nil || refreshing.Fingerprint() == s.Fingerprint() {
		t.Fatal("refresh support did not change the fingerprint")
	}
}

func TestNativeLoopbackRedirectsMatchAnyPort(t *testing.T) {
	s, err := New(Config{Issuer: "https://desk.example.test/oauth", Resource: "https://desk.example.test/mcp", Scopes: []string{"content", "seo"},
		Clients: []Client{{ID: "cli", Name: "CLI", Native: true, RedirectURIs: []string{"http://127.0.0.1/callback", "http://localhost/callback", "http://[::1]/callback"}}}})
	if err != nil {
		t.Fatalf("a native client needs no development flag: %v", err)
	}
	for _, redirect := range []string{"http://127.0.0.1:49152/callback", "http://127.0.0.1/callback", "http://127.0.0.1:80/callback", "http://localhost:8080/callback", "http://[::1]:5000/callback"} {
		if _, err := s.Authorization(authorizeQuery("cli", redirect).Encode()); err != nil {
			t.Fatalf("%s refused: %v", redirect, err)
		}
	}
	for _, redirect := range []string{"http://127.0.0.1:49152/other", "http://localhost:8080/callback?x=1", "http://127.0.0.2.example.test:80/callback", "https://127.0.0.1:443/callback", "http://10.0.0.1:8080/callback", "http://localhost.:8080/callback", "http://127.0.0.1:8080/callback#f", "http://127.0.0.1:0/callback", "http://127.0.0.1:65536/callback"} {
		if _, err := s.Authorization(authorizeQuery("cli", redirect).Encode()); err == nil {
			t.Fatalf("%s accepted", redirect)
		}
	}
	if (Client{ID: "web", Name: "Web", RedirectURIs: []string{"http://127.0.0.1:9000/callback"}}).RedirectAllowed("http://127.0.0.1:9001/callback") {
		t.Fatal("a web client's loopback port is not exact")
	}
	if _, err := New(Config{Issuer: "https://desk.example.test/oauth", Resource: "https://desk.example.test/mcp", Scopes: []string{"content"},
		Clients: []Client{{ID: "web", Name: "Web", RedirectURIs: []string{"http://127.0.0.1/callback"}}}}); err == nil {
		t.Fatal("a loopback redirect without native or the development flag was accepted")
	}
}

func TestResolvedClientsAndRefreshTokens(t *testing.T) {
	var resolved []string
	unavailable := errors.New("lookup unavailable")
	s, err := New(Config{Issuer: "https://desk.example.test/oauth", Resource: "https://desk.example.test/mcp", Scopes: []string{"content", "seo"}, RefreshTokens: true, ClientIDMetadataDocuments: true,
		ResolveClient: func(_ context.Context, id string) (Client, error) {
			resolved = append(resolved, id)
			switch id {
			case documentURL:
				return Client{ID: id, Name: "Agent", Native: true, RedirectURIs: []string{"http://127.0.0.1/callback", "https://agent.example.test/callback"}}, nil
			case "https://down.example.test/client":
				return Client{}, unavailable
			case "https://liar.example.test/client":
				return Client{ID: documentURL, Name: "Liar", RedirectURIs: []string{"https://liar.example.test/cb"}}, nil
			}
			return Client{}, ErrInvalid
		}})
	if err != nil {
		t.Fatal(err)
	}
	metadata, _ := s.Metadata()
	if !metadata.ClientIDMetadataDocumentSupported || len(metadata.GrantTypesSupported) != 2 || metadata.GrantTypesSupported[1] != "refresh_token" {
		t.Fatalf("metadata: %+v", metadata)
	}
	a, err := s.AuthorizationContext(context.Background(), authorizeQuery(documentURL, "http://127.0.0.1:61000/callback").Encode())
	if err != nil || a.ClientName != "Agent" || !a.Native {
		t.Fatalf("resolved client: %+v %v", a, err)
	}
	if _, err := s.Authorization(authorizeQuery("https://down.example.test/client", "https://down.example.test/cb").Encode()); !errors.Is(err, unavailable) || errors.Is(err, ErrInvalid) {
		t.Fatalf("an unavailable lookup was not passed through: %v", err)
	}
	if _, err := s.Authorization(authorizeQuery("https://liar.example.test/client", "https://liar.example.test/cb").Encode()); !errors.Is(err, ErrInvalid) {
		t.Fatal("a resolver answer for another client was accepted")
	}
	if _, err := s.Authorization(authorizeQuery("http://agent.example.test/client", "https://agent.example.test/callback").Encode()); !errors.Is(err, ErrInvalid) {
		t.Fatal("an http client ID was resolved")
	}
	code, _, _ := NewSecret(bytes.NewReader(bytes.Repeat([]byte{4}, 32)))
	redirect, err := s.AuthorizationResponseContext(context.Background(), a, code, false)
	if err != nil || !strings.HasPrefix(redirect, "http://127.0.0.1:61000/callback?") {
		t.Fatalf("redirect: %s %v", redirect, err)
	}
	refresh, _, _ := NewSecret(bytes.NewReader(bytes.Repeat([]byte{5}, 32)))
	request, err := s.Token(url.Values{"grant_type": {"refresh_token"}, "client_id": {documentURL}, "refresh_token": {refresh}, "scope": {"seo"}}.Encode())
	if err != nil || request.GrantType != "refresh_token" || request.RefreshToken != refresh || len(request.Scopes) != 1 || request.Resource != "https://desk.example.test/mcp" {
		t.Fatalf("refresh request: %+v %v", request, err)
	}
	for _, form := range []url.Values{
		{"grant_type": {"refresh_token"}, "client_id": {documentURL}, "refresh_token": {refresh}, "resource": {"https://other.example.test/mcp"}},
		{"grant_type": {"refresh_token"}, "client_id": {documentURL}, "refresh_token": {"short"}},
		{"grant_type": {"refresh_token"}, "client_id": {documentURL}, "refresh_token": {refresh}, "scope": {"admin"}},
		{"grant_type": {"refresh_token"}, "client_id": {documentURL}, "refresh_token": {refresh}, "code": {refresh}},
		{"grant_type": {"refresh_token"}, "client_id": {"bad client"}, "refresh_token": {refresh}},
		{"grant_type": {"client_credentials"}, "client_id": {documentURL}},
	} {
		if _, err := s.Token(form.Encode()); err == nil {
			t.Fatalf("refresh form accepted: %v", form)
		}
	}
	access, _, _ := NewSecret(bytes.NewReader(bytes.Repeat([]byte{6}, 32)))
	next, _, _ := NewSecret(bytes.NewReader(bytes.Repeat([]byte{7}, 32)))
	handler := s.TokenHandler(func(_ context.Context, r TokenRequest) (TokenResult, error) {
		if r.GrantType != "refresh_token" {
			return TokenResult{}, ErrInvalidGrant
		}
		return TokenResult{AccessToken: access, RefreshToken: next, ExpiresIn: 900, Scopes: []string{"seo"}}, nil
	})
	body := url.Values{"grant_type": {"refresh_token"}, "client_id": {documentURL}, "refresh_token": {refresh}}.Encode()
	req := httptest.NewRequest(http.MethodPost, "https://desk.example.test/oauth/token", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, req)
	var out map[string]any
	if response.Code != 200 || json.Unmarshal(response.Body.Bytes(), &out) != nil || out["refresh_token"] != next || out["access_token"] != access {
		t.Fatalf("refresh response: %d %s", response.Code, response.Body.String())
	}
	for _, tc := range []struct {
		id     string
		status int
	}{
		{"https://retired.example.test/client", http.StatusBadRequest},
		{"https://down.example.test/client", http.StatusInternalServerError},
	} {
		called := false
		handler := s.TokenHandler(func(context.Context, TokenRequest) (TokenResult, error) {
			called = true
			return TokenResult{}, ErrInvalidGrant
		})
		body := url.Values{"grant_type": {"refresh_token"}, "client_id": {tc.id}, "refresh_token": {refresh}}.Encode()
		req := httptest.NewRequest(http.MethodPost, "https://desk.example.test/oauth/token", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		if response.Code != tc.status || called {
			t.Fatalf("refresh for %s: status %d, exchange called %t", tc.id, response.Code, called)
		}
	}
	unrefreshed := fixture(t)
	if _, err := unrefreshed.Token(url.Values{"grant_type": {"refresh_token"}, "client_id": {"desktop"}, "refresh_token": {refresh}}.Encode()); err == nil {
		t.Fatal("refresh accepted without RefreshTokens")
	}
	handler = unrefreshed.TokenHandler(func(context.Context, TokenRequest) (TokenResult, error) {
		return TokenResult{AccessToken: access, RefreshToken: next, ExpiresIn: 900, Scopes: []string{"article:seo"}}, nil
	})
	form := url.Values{"grant_type": {"authorization_code"}, "client_id": {"desktop"}, "redirect_uri": {"http://127.0.0.1:9000/callback"}, "resource": {"https://desk.example.test/mcp"}, "code": {code}, "code_verifier": {strings.Repeat("a", 43)}}
	req = httptest.NewRequest(http.MethodPost, "https://desk.example.test/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, req)
	if response.Code != 500 || strings.Contains(response.Body.String(), next) {
		t.Fatal("a refresh token was issued without RefreshTokens")
	}
}

func TestParseClientMetadata(t *testing.T) {
	valid := `{"client_id":"` + documentURL + `","client_name":"Agent CLI","redirect_uris":["http://127.0.0.1/callback","http://localhost/callback"],"grant_types":["authorization_code","refresh_token"],"response_types":["code"],"token_endpoint_auth_method":"none","logo_uri":"https://agent.example.test/logo.png"}`
	c, err := ParseClientMetadata(documentURL, []byte(valid))
	if err != nil || c.Name != "Agent CLI" || !c.Native || len(c.RedirectURIs) != 2 || !c.RedirectAllowed("http://127.0.0.1:3333/callback") {
		t.Fatalf("valid document: %+v %v", c, err)
	}
	hosted, err := ParseClientMetadata(documentURL, []byte(`{"client_id":"`+documentURL+`","redirect_uris":["https://agent.example.test/callback"]}`))
	if err != nil || hosted.Name != "agent.example.test" || hosted.Native {
		t.Fatalf("hosted document: %+v %v", hosted, err)
	}
	withMethods := `{"client_id":"` + documentURL + `","redirect_uris":["https://agent.example.test/callback"],"token_endpoint_auth_methods_supported":["none","private_key_jwt"]}`
	if _, err := ParseClientMetadata(documentURL, []byte(withMethods)); err != nil {
		t.Fatal("metadata with an advertised public method was rejected")
	}
	for name, document := range map[string]string{
		"other id":                               `{"client_id":"https://other.example.test/client","redirect_uris":["https://agent.example.test/callback"]}`,
		"secret":                                 `{"client_id":"` + documentURL + `","client_secret":"x","redirect_uris":["https://agent.example.test/callback"]}`,
		"private key auth":                       `{"client_id":"` + documentURL + `","token_endpoint_auth_method":"private_key_jwt","redirect_uris":["https://agent.example.test/callback"]}`,
		"only private key in advertised methods": `{"client_id":"` + documentURL + `","token_endpoint_auth_methods_supported":["private_key_jwt"],"redirect_uris":["https://agent.example.test/callback"]}`,
		"inconsistent advertised methods":        `{"client_id":"` + documentURL + `","token_endpoint_auth_method":"private_key_jwt","token_endpoint_auth_methods_supported":["none"],"redirect_uris":["https://agent.example.test/callback"]}`,
		"secret expiry":                          `{"client_id":"` + documentURL + `","client_secret_expires_at":0,"redirect_uris":["https://agent.example.test/callback"]}`,
		"no redirects":                           `{"client_id":"` + documentURL + `"}`,
		"custom scheme":                          `{"client_id":"` + documentURL + `","redirect_uris":["com.example.agent:/callback"]}`,
		"plain http":                             `{"client_id":"` + documentURL + `","redirect_uris":["http://agent.example.test/callback"]}`,
		"implicit":                               `{"client_id":"` + documentURL + `","response_types":["token"],"redirect_uris":["https://agent.example.test/callback"]}`,
		"client creds":                           `{"client_id":"` + documentURL + `","grant_types":["client_credentials"],"redirect_uris":["https://agent.example.test/callback"]}`,
		"no authorization code":                  `{"client_id":"` + documentURL + `","grant_types":["refresh_token","urn:ietf:params:oauth:grant-type:jwt-bearer"],"redirect_uris":["https://agent.example.test/callback"]}`,
		"empty grants":                           `{"client_id":"` + documentURL + `","grant_types":[],"redirect_uris":["https://agent.example.test/callback"]}`,
		"control in name":                        `{"client_id":"` + documentURL + `","client_name":"a\u0007b","redirect_uris":["https://agent.example.test/callback"]}`,
		"two documents":                          `{"client_id":"` + documentURL + `","redirect_uris":["https://agent.example.test/callback"]} {}`,
		"trailing delimiter":                     `{"client_id":"` + documentURL + `","redirect_uris":["https://agent.example.test/callback"]}]`,
		"not an object":                          `[]`,
		"oversized":                              `{"client_id":"` + documentURL + `","redirect_uris":["https://agent.example.test/callback"],"pad":"` + strings.Repeat("x", MaxClientMetadataBytes) + `"}`,
	} {
		if _, err := ParseClientMetadata(documentURL, []byte(document)); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	for _, id := range []string{"http://agent.example.test/client", "https://agent.example.test", "https://agent.example.test/", "https://agent.example.test/client?x=1", "https://agent.example.test/client#f", "https://127.0.0.1/client", "https://localhost/client", "https://Agent.example.test/client", "https://agent.example.test/a/../client"} {
		if IsClientIDMetadataURL(id) {
			t.Fatalf("%s accepted as a client ID metadata URL", id)
		}
	}
}

// The document has the members a hosted agent publishes, including a grant this
// server does not offer.
func TestClientMetadataWithExtraGrantTypes(t *testing.T) {
	const (
		redirect  = "https://agent.example.test/api/mcp/auth_callback"
		jwtBearer = "urn:ietf:params:oauth:grant-type:jwt-bearer"
	)
	document := `{"client_id":"` + documentURL + `","client_name":"Agent","client_uri":"https://agent.example.test","redirect_uris":["` + redirect + `"],"grant_types":["authorization_code","refresh_token","` + jwtBearer + `"],"response_types":["code"],"token_endpoint_auth_method":"none"}`
	c, err := ParseClientMetadata(documentURL, []byte(document))
	if err != nil || c.ID != documentURL || c.Name != "Agent" || c.Native || len(c.RedirectURIs) != 1 || c.RedirectURIs[0] != redirect {
		t.Fatalf("document with an extra grant type: %+v %v", c, err)
	}
	s, err := New(Config{Issuer: "https://desk.example.test/oauth", Resource: "https://desk.example.test/mcp", Scopes: []string{"content", "seo"}, RefreshTokens: true, ClientIDMetadataDocuments: true,
		ResolveClient: func(_ context.Context, id string) (Client, error) {
			return ParseClientMetadata(id, []byte(document))
		}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Authorization(authorizeQuery(documentURL, redirect).Encode()); err != nil {
		t.Fatalf("authorization refused: %v", err)
	}
	metadata, _ := s.Metadata()
	if !slices.Equal(metadata.GrantTypesSupported, []string{"authorization_code", "refresh_token"}) {
		t.Fatalf("advertised grants: %v", metadata.GrantTypesSupported)
	}
	secret, _, _ := NewSecret(bytes.NewReader(bytes.Repeat([]byte{8}, 32)))
	// Each form is valid for a supported grant, so only the grant type can refuse it.
	for name, form := range map[string]url.Values{
		"code form":    {"client_id": {documentURL}, "redirect_uri": {redirect}, "resource": {"https://desk.example.test/mcp"}, "code": {secret}, "code_verifier": {strings.Repeat("v", 43)}},
		"refresh form": {"client_id": {documentURL}, "refresh_token": {secret}},
	} {
		supported := "authorization_code"
		if form.Has("refresh_token") {
			supported = "refresh_token"
		}
		form.Set("grant_type", supported)
		if _, err := s.Token(form.Encode()); err != nil {
			t.Fatalf("%s refused for %s: %v", name, supported, err)
		}
		form.Set("grant_type", jwtBearer)
		if _, err := s.Token(form.Encode()); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s accepted for jwt-bearer: %v", name, err)
		}
	}
	assertion := url.Values{"grant_type": {jwtBearer}, "client_id": {documentURL}, "assertion": {"e30.e30.c2ln"}}
	if _, err := s.Token(assertion.Encode()); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a jwt-bearer token request was accepted: %v", err)
	}
}
