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

// ErrInvalidGrant covers invalid, expired or already used authorization grants.
var ErrInvalidGrant = errors.New("invalid authorization grant")

// TokenResult is returned by the host only after atomic code consumption or
// refresh-token rotation. RefreshToken is optional and needs RefreshTokens.
type TokenResult struct {
	AccessToken  string
	RefreshToken string
	ExpiresIn    int64
	Scopes       []string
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
//
// A refresh request reaches exchange with GrantType "refresh_token". exchange must
// find the grant by DigestSecret(RefreshToken), return ErrInvalidGrant unless it is
// current, unexpired and was issued to ClientID, keep Scopes within the original
// grant, and replace the refresh token in the same atomic step. If the host keeps
// client revocation state, check it during that step. A refresh token
// presented again after its rotation should end the whole grant.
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
		request, err := s.TokenContext(r.Context(), string(body))
		if errors.Is(err, ErrInvalid) {
			fail(http.StatusBadRequest, "invalid_request")
			return
		}
		if err != nil {
			fail(http.StatusInternalServerError, "server_error")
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
		if !validSecret(result.AccessToken) || result.ExpiresIn < 1 || result.ExpiresIn > 900 || len(result.Scopes) == 0 ||
			(result.RefreshToken != "" && (!s.refresh || !validSecret(result.RefreshToken) || result.RefreshToken == result.AccessToken)) {
			fail(http.StatusInternalServerError, "server_error")
			return
		}
		//nolint:gosec // A successful OAuth token response must contain the issued access token.
		_ = json.NewEncoder(w).Encode(struct {
			AccessToken  string `json:"access_token"`
			TokenType    string `json:"token_type"`
			ExpiresIn    int64  `json:"expires_in"`
			RefreshToken string `json:"refresh_token,omitempty"`
			Scope        string `json:"scope"`
		}{result.AccessToken, "Bearer", result.ExpiresIn, result.RefreshToken, strings.Join(result.Scopes, " ")})
	})
}
