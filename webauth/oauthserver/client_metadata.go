package oauthserver

import (
	"bytes"
	"encoding/json"
	"net/url"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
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
// (token_endpoint_auth_method none) that use the authorization code flow.
// Redirect URIs are https, or http on a loopback host, which makes the client
// native: its loopback redirects then match any port. A missing client_name
// becomes the document's host name. Fetching the document, bounding its size
// and time, and refusing private network destinations stay with the host.
func ParseClientMetadata(id string, document []byte) (Client, error) {
	if !IsClientIDMetadataURL(id) || len(document) > MaxClientMetadataBytes || !utf8.Valid(document) {
		return Client{}, ErrInvalid
	}
	var doc struct {
		ClientID                string   `json:"client_id"`
		ClientName              *string  `json:"client_name"`
		ClientSecret            *string  `json:"client_secret"`
		RedirectURIs            []string `json:"redirect_uris"`
		TokenEndpointAuthMethod *string  `json:"token_endpoint_auth_method"`
		GrantTypes              []string `json:"grant_types"`
		ResponseTypes           []string `json:"response_types"`
	}
	decoder := json.NewDecoder(bytes.NewReader(document))
	if err := decoder.Decode(&doc); err != nil || decoder.More() {
		return Client{}, ErrInvalid
	}
	if doc.ClientID != id || doc.ClientSecret != nil ||
		(doc.TokenEndpointAuthMethod != nil && *doc.TokenEndpointAuthMethod != "none") ||
		len(doc.RedirectURIs) == 0 || len(doc.RedirectURIs) > 16 {
		return Client{}, ErrInvalid
	}
	if doc.GrantTypes != nil {
		if !slices.Contains(doc.GrantTypes, "authorization_code") {
			return Client{}, ErrInvalid
		}
		for _, grant := range doc.GrantTypes {
			if grant != "authorization_code" && grant != "refresh_token" {
				return Client{}, ErrInvalid
			}
		}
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
