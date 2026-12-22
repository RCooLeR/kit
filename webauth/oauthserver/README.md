# OAuth protocol primitives for public clients

`webauth/oauthserver` validates a client registry, redirect URIs, resource identifiers, S256 PKCE
authorization and token requests, and generates RFC 8414 / RFC 9728 metadata. It provides one-use
credential generation helpers, a registered redirect builder and a bounded token HTTP wrapper. The
wrapper reports the scopes actually returned by the host. It performs no outbound requests and no
dynamic client registration.

Optional parts, all off by default:

- `Client.Native` marks an installed application (RFC 8252). Its registered loopback redirect URIs
  (`http://127.0.0.1/...`, `http://[::1]/...`, `http://localhost/...`) match any port with the same
  path and query, and are accepted without `AllowLoopbackHTTP`. Other redirect URIs stay exact.
- `Config.ResolveClient` finds clients outside the configured list, such as a client ID metadata
  document URL. `IsClientIDMetadataURL` checks the URL form and `ParseClientMetadata` validates a
  fetched document for a public client. Fetching it stays with the host: bound its size to
  `MaxClientMetadataBytes`, bound the time, refuse private network destinations, and apply the
  host's allowlist. Use `AuthorizationContext`, `AuthorizationResponseContext` and `TokenContext`
  so the resolver sees the request context. A client metadata document can advertise a list of
  authentication methods. The parser supports the public method `none` and accepts the legacy
  singular field when the list is absent. A document that lists `grant_types` must include
  `authorization_code`. Other listed grants are ignored: the token endpoint accepts only
  `authorization_code` and, with `Config.RefreshTokens`, `refresh_token`.
- `Config.RefreshTokens` accepts the `refresh_token` grant and lets the host return a
  `TokenResult.RefreshToken`. The exchange callback must find the grant by
  `DigestSecret(request.RefreshToken)`, check that it is current, unexpired and was issued to
  `request.ClientID`, keep `request.Scopes` within the original grant and rotate the refresh token in
  the same atomic step. A metadata-document client must also pass the current resolver policy
  during refresh. The host can serve still-admitted clients from a validated cache during a transient
  metadata outage. Apply any stored client revocations in the atomic grant check. A rotated refresh
  token presented again should end the whole grant.
- `Config.ClientIDMetadataDocuments` advertises `client_id_metadata_document_supported`.

`Token` and `TokenHandler` check that a token request is well formed and names a registered client,
redirect URI and the resource. They keep no codes, so redeeming one is the host's decision. The
exchange callback must find the grant by `DigestSecret(request.Code)` and return `ErrInvalidGrant`
unless all of this holds:

- the code is unexpired and not yet used;
- `request.ClientID`, `request.RedirectURI` and `request.Resource` equal the ones the code was issued
  for;
- `VerifyPKCE(challenge, request.Verifier)` is true for the challenge stored with the code. Without
  this check PKCE protects nothing.

This package is not an authorization server by itself. The host must implement browser-bound
consent, CSRF protection, access policies, admission and cleanup limits, per-user revocation,
durable atomic one-use authorization-code consumption, credential-digest storage, original
expiry, restore behavior and protected-resource authorization. An access token is valid only for
its configured resource. The exchange callback must complete the code-consumption and token-digest
write atomically before returning the token; a lost response may require a new authorization.
The host must enforce request deadlines, trusted Host and Origin checks and TLS. Configuration
changes must invalidate outstanding grants, including when a previous configuration is restored;
the fingerprint alone cannot prevent an A-to-B-to-A transition. Use a durable monotonic activation
generation alongside the fingerprint.

Registered redirect URIs are exact strings, including loopback ports, except the loopback URIs of a
native client. HTTP is otherwise allowed only for explicit loopback development configuration.
The redirect keeps the registered query bytes and appends the OAuth response values. Existing query
parameters must avoid OAuth response names. Issuer and resource are bounded canonical absolute URLs. Paths
with encoded characters, dot segments, or empty fragments are refused. OAuth `state` is optional,
bounded printable ASCII, and is returned exactly if supplied. The host must not log request bodies,
state, authorization codes, PKCE verifiers, token values, or browser credentials.
