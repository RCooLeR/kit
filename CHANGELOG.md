# Changelog

Versions will follow semantic versioning once the first one is tagged. Before 1.0 a minor version
may change interfaces; such changes are listed here.

## Unreleased

- Added optional `SideFiles` to `backup/offsite` for small checkpoints in an existing folder or bucket. Archive rotation leaves these files alone.

- SMTP supports TLS-only XOAUTH2, visible sender names, copies, `Auto-Submitted` and an optional message limit up to 16 MiB.

- Added `sqlengine` and `sqlmigrate` for PostgreSQL, MySQL and MariaDB. The existing
  PostgreSQL-only `dbmigrate` package remains available.
- Added `s3`, `s3/s3test`, `backup`, `backup/backuptest` and `backup/offsite`. Database
  tools receive credentials through a Unix file descriptor. Archive reading is portable.
- Added `outboundhttp` for public-only outbound requests and `smtpmail`, `postmark` and
  `sparkpost` for single-recipient submissions with a durable callback.
- `mailgun` and `sendgrid` accept reply addresses, list and threading headers, inline
  images and files. `awsses.Client.SendMessage` supports the same fields alongside
  the existing SDK-based `Send` method.

- `dbmigrate` uses a dedicated PostgreSQL session with context-aware setup, migrations and version
  checks. Lock contention and failed setup release the pool connection. `dbpg` bounds the full
  startup retry window, including each ping and backoff.
- `webauth/oauthserver` checks the authentication methods advertised by metadata-document clients
  and reapplies dynamic client policy during refresh. Authorization responses preserve the registered
  query bytes, and native loopback redirects accept any valid port.
- `webauth/oauthserver`: `ParseClientMetadata` ignores grant types it does not know instead of
  refusing the document. `authorization_code` must still be listed when `grant_types` is present,
  and the token endpoint accepts the same grants as before.
- `webauth/federation` scopes attempt cookies to the application's public base path and requires an
  unambiguous client file. `webauth/oidcsso` limits back-channel response bodies to 512 KiB.
- `mqttx` reports broker-refused subscriptions on connect and reconnect. `herald` syncs spool
  entries before reporting them queued and validates the configured base URL.
- `healthcheck` omits URL values from failure messages. `mcpx/mcpxtest` checks the full tool result
  for secrets and redacts its own diagnostics.

- `webauth/oauthserver`: optional parts for agent clients, all off by default and leaving an
  existing registry's fingerprint unchanged: `Client.Native` loopback redirects on any port
  (RFC 8252), `Config.ResolveClient` with `AuthorizationContext`, `TokenContext` and
  `AuthorizationResponseContext`, client ID metadata document helpers (`IsClientIDMetadataURL`,
  `ParseClientMetadata`), the `refresh_token` grant (`Config.RefreshTokens`,
  `TokenRequest.GrantType`, `TokenRequest.RefreshToken`, `TokenRequest.Scopes`,
  `TokenResult.RefreshToken`) and `client_id_metadata_document_supported` in the metadata. A
  configuration may now hold 32 scopes. The token handler answers `server_error` instead of
  `invalid_request` when a resolver cannot look a client up.
- `directmail`: a destination has twelve seconds up to the submission boundary instead of four
  (connecting is still limited to four), and the final reply is waited for until `Timeout`, so
  greeting delays no longer fail every attempt. New `Options.EndpointTimeout`; `Timeout` still
  defaults to twenty seconds and may now be raised to ten minutes.
- `directmail`: the standard resolver is asked for fully qualified names, so a DNS search list
  never applies to a recipient domain, and a message with a carriage return outside CRLF is refused
  as `invalid_message`.
- `webauth/federation`: a callback with a state that is not the cookie's no longer clears the
  attempt cookie, and a cookie name with the `__Host-` prefix is set with path `/`, which browsers
  require for it.
- `webauth/oauthserver`: the documentation spells out what a token exchange must check, the PKCE
  verifier included.
- `measurement`: a refusal that cannot be saved removes the stored choice.
- `cockpit`: an item path with a backslash, tab or line break is refused.

- `directmail`: bounded single-recipient direct-to-MX SMTP over verified STARTTLS, with pinned public destinations and an explicit durable submission boundary; queues and sender authentication remain host-owned.

- `searchconsole`: bounded, read-only top-query reports for one URL-prefix property page; token and page authority remain host-owned.
- Add a bounded SendGrid sending adapter with optional private acknowledgement ID.
- Add an embedded, consent-gated direct GA4 page measurement runtime.

- `webauth/oauthserver`: bounded pre-registered public-client OAuth request, PKCE, metadata and token-response primitives; consent and durable authorization stay host-owned.
- Add a bounded Mailgun sending adapter with explicit submission outcomes.

First set of packages, extracted from existing services while building Herald.

- `awsses`: one bounded Amazon SES v2 submission with an explicit durable boundary and conservative uncertain-send outcomes.

- `httpclient`: bounded outbound HTTP with explicit destination and redirect policy, injectable
  transport and redacted errors. The caller owns retry and uncertain-write handling.

- `webauth/oidcsso` supports OpenID Connect sign-in with S256 PKCE, lazy discovery,
  passive browser sign-in, and optional signed MFA assurance.
- `webauth/federation`: the browser side of OpenID Connect sign-in. `LoadFile` reads an
  application's client file (unknown members refused, the secret file next to it), and `Flow`
  serves `StartPath` and `CallbackPath`: attempts bound to one browser by a host-only Lax cookie
  and a single-use record of its digest (`Attempts`, `NewMemoryAttempts`), strict callback checks,
  passive checks that fall back to the local sign-in, brokered social providers, and
  `PurposeLink` for linking the signed-in account. A rejected callback of a found attempt keeps
  its `Purpose` and `Carry`, so a failed link lands on the link's failure page.

- `buildinfo`, `secret`, `healthcheck`, `healthcheck/healthcheckcli`, `httpserver`, `jsonhttp`,
  `retry`, `logx`, `promx`, `dbpg`, `dbmigrate`, `testpg`.
- `herald`: the client of the Herald notification service, with a disk spool. Only an event Herald
  refuses for its content is dropped; a refusal of the producer (`AccessError`: a key Herald does
  not accept, a route that is gone) keeps the spool, and `Options.OnAccessError` reports it.
- `herald`: `PutSettings` (a user's language, time zone, quiet hours and preferences), and
  `VerifyCallback`, `CallbackHandler` and `SignCallback` for the signed answer callbacks.
- `herald`: `ForwardAnswer` passes on a tap on an action button in the producer's own app (Web Push
  or FCM) to the service.
- `webauth`: argon2id password hashing, tokens stored as digests, an attempt limiter that never
  forgets a key with no attempts left to make room.
- `webauth`: TOTP enrollment and six-digit code matching. Persist the last accepted counter
  per credential and update it atomically to prevent replay.
- `secret`: `Strict` drops a UTF-8 byte order mark at the start of a file.
- `cockpit`: the handler and types of an application's cockpit summary (`GET /api/v1/cockpit` with
  a bearer key compared in constant time; 404 without a key).
- `mcpx`: an application's MCP endpoint on the official Go SDK (`/mcp`, Streamable HTTP without
  sessions, JSON answers) behind a bearer key compared in constant time, 404 without a key. Limits
  on the body (1 MiB by default) and on each tool call (30 s), recovery from panics, one `Call`
  report per tool call (tool, read-only, target, result, duration, cause; never the arguments),
  `Read` and `Write` tool descriptions with their hints, and errors: an `Error` reaches the client
  as written, any other error is replaced by a general message. `mcpx/mcpxtest`: an in-memory
  session, tool calls as text, and `FindSecret` / `NoSecret` for output checks; a JSON field named
  just `token` counts as an identifier, not a secret.
- `herald`: `Run` with an interval of zero or less replays every `DefaultReplayInterval` instead of
  panicking.
- `dbpg`: `Options.WaitFor` keeps trying a database that is still starting.
- `mqttx`: an MQTT client for services that publish (Eclipse Paho): retained availability with a
  last will, QoS 1 publish with a timeout, subscriptions and handlers renewed on every reconnect,
  and a replay when Home Assistant announces its birth. `Close` ends the handlers' context, and no
  connect publishes "online" once `Close` has begun. `DeferOnline` with `SetAvailability` lets a
  service mark itself online only once it has a good state.
- `hamqtt`: Home Assistant MQTT discovery configs (`default_entity_id` included) and topics, with
  checks of the IDs; standard library only.
- Licensed under MIT.
- The TypeScript packages (`@rcooler/*`) live in their own repository,
  [web-kit](https://github.com/RCooLeR/web-kit).
