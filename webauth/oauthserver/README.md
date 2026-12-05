# OAuth protocol primitives for pre-registered public clients

`webauth/oauthserver` validates a fixed client registry, exact redirect URIs, resource identifiers,
S256 PKCE authorization and token requests, and generates RFC 8414 / RFC 9728 metadata. It provides
one-use credential generation helpers, a registered redirect builder and a bounded token HTTP
wrapper. The wrapper reports the scopes actually returned by the host. It performs no outbound
requests, dynamic registration, refresh-token exchange, or client metadata discovery.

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

In this version, registered redirect URIs are exact strings, including loopback ports. HTTP is
allowed only for explicit loopback development configuration. Existing redirect query parameters
must not use OAuth response names. Issuer and resource are bounded canonical absolute URLs; paths
with encoded characters, dot segments, or empty fragments are refused. OAuth `state` is optional,
bounded printable ASCII, and is returned exactly if supplied. The host must not log request bodies,
state, authorization codes, PKCE verifiers, token values, or browser credentials.
