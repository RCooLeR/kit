package oauthserver

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func fixture(t *testing.T) *Server {
	t.Helper()
	s, err := New(Config{Issuer: "https://desk.example.test/oauth", Resource: "https://desk.example.test/mcp", Clients: []Client{{ID: "desktop", Name: "Desktop", RedirectURIs: []string{"http://127.0.0.1:9000/callback"}}}, Scopes: []string{"article:text", "article:seo"}, AllowLoopbackHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	return s
}
func TestAuthorizationAndTokenParsing(t *testing.T) {
	s := fixture(t)
	verifier := strings.Repeat("a", 43)
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	q := url.Values{"response_type": {"code"}, "client_id": {"desktop"}, "redirect_uri": {"http://127.0.0.1:9000/callback"}, "resource": {"https://desk.example.test/mcp"}, "scope": {"article:text article:seo"}, "code_challenge": {challenge}, "code_challenge_method": {"S256"}}
	a, err := s.Authorization(q.Encode())
	if err != nil || a.HasState || len(a.Scopes) != 2 || !VerifyPKCE(a.Challenge, verifier) {
		t.Fatalf("authorization: %+v %v", a, err)
	}
	q.Set("state", "")
	a, err = s.Authorization(q.Encode())
	if err != nil || !a.HasState || a.State != "" {
		t.Fatal("optional state not preserved")
	}
	q.Add("client_id", "desktop")
	if _, err = s.Authorization(q.Encode()); err == nil {
		t.Fatal("duplicate accepted")
	}
	q.Del("client_id")
	q.Set("client_id", "desktop")
	q.Set("redirect_uri", "http://127.0.0.1:9001/callback")
	if _, err = s.Authorization(q.Encode()); err == nil {
		t.Fatal("redirect substitution accepted")
	}
	secret, digest, err := NewSecret(bytes.NewReader(bytes.Repeat([]byte{1}, 32)))
	if err != nil || digest == ([32]byte{}) {
		t.Fatal("secret generation failed")
	}
	token := url.Values{"grant_type": {"authorization_code"}, "client_id": {"desktop"}, "redirect_uri": {"http://127.0.0.1:9000/callback"}, "resource": {"https://desk.example.test/mcp"}, "code": {secret}, "code_verifier": {verifier}}
	if _, err = s.Token(token.Encode()); err != nil {
		t.Fatal(err)
	}
	token.Set("resource", "https://other.example.test/mcp")
	if _, err = s.Token(token.Encode()); err == nil {
		t.Fatal("wrong resource accepted")
	}
	if VerifyPKCE(challenge, strings.Repeat("b", 43)) {
		t.Fatal("wrong verifier accepted")
	}
}

func TestConfigurationAndRedirectSafety(t *testing.T) {
	const redirectURI = "https://client.example.test/callback?keep=1&caption=read%20only&first=%2f"
	base := Config{Issuer: "https://desk.example.test/oauth", Resource: "https://desk.example.test/mcp", Clients: []Client{{ID: "desktop", Name: "Desktop", RedirectURIs: []string{redirectURI}}}, Scopes: []string{"article:text", "article:seo"}}
	server, err := New(base)
	if err != nil {
		t.Fatal(err)
	}
	original := server.Fingerprint()
	reordered := base
	reordered.Scopes = []string{"article:seo", "article:text"}
	same, err := New(reordered)
	if err != nil || same.Fingerprint() != original {
		t.Fatal("fingerprint unstable across equivalent ordering")
	}
	changed := base
	changed.Clients = []Client{{ID: "desktop", Name: "Changed", RedirectURIs: []string{redirectURI}}}
	newServer, err := New(changed)
	if err != nil || newServer.Fingerprint() == original {
		t.Fatal("changed client not detected")
	}
	for _, redirect := range []string{"https://client.example.test/callback?code=attacker", "https://client.example.test/callback?state=x", "https://client.example.test/callback?iss=x"} {
		invalid := base
		invalid.Clients = []Client{{ID: "desktop", Name: "Desktop", RedirectURIs: []string{redirect}}}
		if _, err := New(invalid); err == nil {
			t.Fatalf("reserved response field accepted: %s", redirect)
		}
	}
	invalid := base
	invalid.Clients = []Client{{ID: "desktop", Name: "bad\nname", RedirectURIs: []string{"https://client.example.test/callback"}}}
	if _, err := New(invalid); err == nil {
		t.Fatal("control in client name accepted")
	}
	for _, value := range []string{"https://desk.example.test/a/../mcp", "https://desk.example.test/a/./mcp", "https://desk.example.test/mcp#", "https://desk.example.test/mcp?"} {
		invalid := base
		invalid.Resource = value
		if _, err := New(invalid); err == nil {
			t.Fatalf("noncanonical resource accepted: %q", value)
		}
	}
	invalid = base
	invalid.Resource = "https://DESK.example.test/mcp"
	if _, err := New(invalid); err == nil {
		t.Fatal("noncanonical host accepted")
	}
	secret, _, err := NewSecret(bytes.NewReader(bytes.Repeat([]byte{2}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	req := AuthorizationRequest{ClientID: "desktop", RedirectURI: redirectURI, Resource: base.Resource, HasState: true, State: ""}
	result, err := server.AuthorizationResponse(req, secret, false)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(result, redirectURI+"&") {
		t.Fatal("authorization response changed the redirect's existing query")
	}
	u, err := url.Parse(result)
	if err != nil || u.Query().Get("keep") != "1" || u.Query().Get("code") != secret || u.Query().Get("iss") != base.Issuer {
		t.Fatal("invalid authorization redirect")
	}
	if _, ok := u.Query()["state"]; !ok {
		t.Fatal("empty state was not preserved")
	}
	req.RedirectURI = "https://attacker.example.test/callback"
	if _, err := server.AuthorizationResponse(req, secret, false); err == nil {
		t.Fatal("unregistered redirect accepted")
	}
}

func TestTokenHandlerBoundsAndRedaction(t *testing.T) {
	s := fixture(t)
	secret, _, err := NewSecret(bytes.NewReader(bytes.Repeat([]byte{3}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{"grant_type": {"authorization_code"}, "client_id": {"desktop"}, "redirect_uri": {"http://127.0.0.1:9000/callback"}, "resource": {"https://desk.example.test/mcp"}, "code": {secret}, "code_verifier": {strings.Repeat("a", 43)}}
	calls := 0
	handler := s.TokenHandler(func(_ context.Context, _ TokenRequest) (TokenResult, error) {
		calls++
		return TokenResult{}, errors.New("sensitive provider detail")
	})
	request := httptest.NewRequest(http.MethodPost, "https://desk.example.test/oauth/token", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != 500 || strings.Contains(response.Body.String(), "sensitive") || strings.Contains(response.Body.String(), secret) || calls != 1 {
		t.Fatal("server failure exposed data")
	}
	handler = s.TokenHandler(func(_ context.Context, _ TokenRequest) (TokenResult, error) {
		return TokenResult{AccessToken: secret, ExpiresIn: 900, Scopes: []string{"article:seo"}}, nil
	})
	request = httptest.NewRequest(http.MethodPost, "https://desk.example.test/oauth/token", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != 200 || response.Header().Get("Cache-Control") != "no-store" || !strings.Contains(response.Body.String(), secret) || !strings.Contains(response.Body.String(), `"scope":"article:seo"`) {
		t.Fatal("valid token response")
	}
}
