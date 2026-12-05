package oauthserver

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
)

// ErrInvalidGrant covers invalid, expired or already used authorization codes.
var ErrInvalidGrant = errors.New("invalid authorization grant")

// TokenResult is returned by the host only after atomic code consumption.
type TokenResult struct {
	AccessToken string
	ExpiresIn   int64
	Scopes      []string
}

// TokenHandler validates the wire request and never reveals a host error to a client.
//
// The request reaching exchange is well formed, nothing more: this package keeps no
// codes, so exchange decides whether the code may be redeemed. It must find the grant
// by DigestSecret(Code) and return ErrInvalidGrant unless the code is unexpired and
// unused, ClientID, RedirectURI and Resource equal the grant's, and
// VerifyPKCE(grant's challenge, Verifier) is true. Without that last check PKCE
// protects nothing. It must consume the code and persist only the token digest in one
// atomic step.
func (s *Server) TokenHandler(exchange func(context.Context, TokenRequest) (TokenResult, error)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
		w.Header().Set("Content-Type", "application/json")
		fail := func(code int, name string) {
			w.WriteHeader(code)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": name})
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			fail(http.StatusMethodNotAllowed, "invalid_request")
			return
		}
		content, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil ||
			len(r.Header.Values("Content-Type")) != 1 ||
			r.Header.Get("Content-Encoding") != "" ||
			content != "application/x-www-form-urlencoded" ||
			r.URL.RawQuery != "" ||
			r.URL.ForceQuery ||
			len(r.Header.Values("Authorization")) != 0 ||
			exchange == nil {
			fail(http.StatusBadRequest, "invalid_request")
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, MaxQueryBytes+1))
		if err != nil || len(body) > MaxQueryBytes {
			fail(http.StatusBadRequest, "invalid_request")
			return
		}
		request, err := s.Token(string(body))
		if err != nil {
			fail(http.StatusBadRequest, "invalid_request")
			return
		}
		result, err := exchange(r.Context(), request)
		if errors.Is(err, ErrInvalidGrant) {
			fail(http.StatusBadRequest, "invalid_grant")
			return
		}
		if err != nil {
			fail(http.StatusInternalServerError, "server_error")
			return
		}
		seen := map[string]bool{}
		for _, scope := range result.Scopes {
			if !s.scopes[scope] || seen[scope] {
				fail(http.StatusInternalServerError, "server_error")
				return
			}
			seen[scope] = true
		}
		if !validSecret(result.AccessToken) || result.ExpiresIn < 1 || result.ExpiresIn > 900 || len(result.Scopes) == 0 {
			fail(http.StatusInternalServerError, "server_error")
			return
		}
		//nolint:gosec // A successful OAuth token response must contain the issued access token.
		_ = json.NewEncoder(w).Encode(struct {
			AccessToken string `json:"access_token"`
			TokenType   string `json:"token_type"`
			ExpiresIn   int64  `json:"expires_in"`
			Scope       string `json:"scope"`
		}{result.AccessToken, "Bearer", result.ExpiresIn, strings.Join(result.Scopes, " ")})
	})
}
