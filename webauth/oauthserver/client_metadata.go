package oauthserver

import (
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"net/url"
	"slices"
	"strings"
	"unicode"
)

// MaxClientMetadataBytes bounds a client ID metadata document. The host must
// stop reading a response at this size.
const MaxClientMetadataBytes = 8 << 10

// IsClientIDMetadataURL reports whether id has the form of a client ID
// metadata document URL: a canonical https URL with a path, no query, no
// fragment and no loopback host.
func IsClientIDMetadataURL(id string) bool {
	if len(id) > MaxClientIDBytes || !strings.HasPrefix(id, "https://") || !validURL(id, false, false) {
		return false
	}
	u, err := url.Parse(id)
	return err == nil && u.Path != "" && u.Path != "/"
}

// ParseClientMetadata validates a fetched client ID metadata document for the
// public client id and returns it as a Client. It accepts only public clients
// (token_endpoint_auth_method none) that use the authorization code flow. When
// grant_types is present it must list authorization_code. Any other grant listed
// there is ignored: TokenContext alone decides which grants the server accepts.
// Redirect URIs are https, or http on a loopback host, which makes the client
// native: its loopback redirects then match any port. A missing client_name
// becomes the document's host name. Fetching the document, bounding its size
// and time, and refusing private network destinations stay with the host.
func ParseClientMetadata(id string, document []byte) (Client, error) {
	if !IsClientIDMetadataURL(id) || len(document) > MaxClientMetadataBytes {
		return Client{}, ErrInvalid
	}
	var doc struct {
		ClientID                          string         `json:"client_id"`
		ClientName                        *string        `json:"client_name"`
		ClientSecret                      jsontext.Value `json:"client_secret"`
		ClientSecretExpiresAt             jsontext.Value `json:"client_secret_expires_at"`
		RedirectURIs                      []string       `json:"redirect_uris"`
		TokenEndpointAuthMethod           jsontext.Value `json:"token_endpoint_auth_method"`
		TokenEndpointAuthMethodsSupported jsontext.Value `json:"token_endpoint_auth_methods_supported"`
		GrantTypes                        []string       `json:"grant_types"`
		ResponseTypes                     []string       `json:"response_types"`
	}
	if err := json.Unmarshal(document, &doc); err != nil {
		return Client{}, ErrInvalid
	}
	if doc.ClientID != id || len(doc.ClientSecret) != 0 || len(doc.ClientSecretExpiresAt) != 0 ||
		!supportsPublicAuth(doc.TokenEndpointAuthMethod, doc.TokenEndpointAuthMethodsSupported) ||
		len(doc.RedirectURIs) == 0 || len(doc.RedirectURIs) > 16 {
		return Client{}, ErrInvalid
	}
	if doc.GrantTypes != nil && !slices.Contains(doc.GrantTypes, "authorization_code") {
		return Client{}, ErrInvalid
	}
	if doc.ResponseTypes != nil && !slices.Equal(doc.ResponseTypes, []string{"code"}) {
		return Client{}, ErrInvalid
	}
	u, _ := url.Parse(id)
	name := u.Hostname()
	if doc.ClientName != nil {
		name = strings.TrimSpace(*doc.ClientName)
	}
	if name == "" || len(name) > 128 || strings.ContainsFunc(name, unicode.IsControl) {
		return Client{}, ErrInvalid
	}
	c := Client{ID: id, Name: name, RedirectURIs: slices.Clone(doc.RedirectURIs)}
	for _, uri := range c.RedirectURIs {
		if _, native := nativeLoopback(uri); native {
			c.Native = true
		}
	}
	if !validClient(c, false, true) {
		return Client{}, ErrInvalid
	}
	return c, nil
}

// Client ID metadata uses the advertised list when present, with the singular field as a fallback.
func supportsPublicAuth(method, methods jsontext.Value) bool {
	var single string
	if len(method) != 0 && (json.Unmarshal(method, &single) != nil || single == "") {
		return false
	}
	if len(methods) == 0 {
		return single == "" || single == "none"
	}
	var supported []string
	if json.Unmarshal(methods, &supported) != nil || !slices.Contains(supported, "none") ||
		(single != "" && !slices.Contains(supported, single)) {
		return false
	}
	for _, name := range supported {
		switch name {
		case "", "client_secret_basic", "client_secret_post", "client_secret_jwt":
			return false
		}
	}
	return true
}
