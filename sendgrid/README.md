# SendGrid transport

The package sends one recipient and plain text and/or HTML through SendGrid's fixed global or EU HTTPS mail endpoint. The region is configured as us (global) or eu; EU regional sending requires a qualifying account, EU subuser and EU sending IP. An API key with Mail Send permission remains deployment-owned. The adapter explicitly disables click, open, subscription and Google Analytics tracking and never enables suppression bypasses.

Each call makes one application attempt with redirects disabled; a caller-supplied transport is trusted and must not retry. The host's callback records its durable submission boundary immediately before the HTTP attempt. The caller must bound input allocations; the adapter caps the serialized JSON request at 2 MiB and the response body at 16 KiB. No network call occurs during construction.

HTTP 202 records acceptance, not inbox delivery. A single printable, nonempty X-Message-ID value of at most 256 bytes is returned as private correlation data. Missing, duplicate, malformed or oversized IDs are discarded; the status remains accepted, even if reading the response body fails. The response header is distinct from SendGrid's sg_message_id and SMTP Message-ID; this package does not implement event correlation. Provider and transport errors are redacted. A callback error is returned unchanged.

429 is throttled, explicit request or authentication errors are rejected, and a lost response or unrecognized status after the boundary is unknown. Unknown sends require reconciliation before another attempt. The fixed hostname does not constrain DNS or the deployment's dialer. Response header limits belong to the configured HTTP transport. Configure network policy and key rotation on the host.

See SendGrid's [Mail Send API](https://www.twilio.com/docs/sendgrid/api-reference/mail-send/mail-send), [response status definitions](https://www.twilio.com/docs/sendgrid/api-reference/how-to-use-the-sendgrid-v3-api/responses), [X-Message-ID](https://www.twilio.com/docs/sendgrid/glossary/x-message-id) and [SendGrid message ID](https://www.twilio.com/docs/sendgrid/glossary/message-id).

## Message fields

Use `ReplyTo` for one mailbox. `Headers` accepts `List-Unsubscribe`, `List-Unsubscribe-Post`,
`Message-ID`, `In-Reply-To` and `References`. Each may appear once. A `Reply-To` header
can supply the reply address when `ReplyTo` is empty. Header injection and duplicate
names fail before the callback.

Supply up to 16 files in total. Each `InlineAsset` needs a unique bare `CID`, an image
`ContentType` and `Data`. Reference it in HTML as `cid:logo` for a CID of `logo`. The
optional `Name` defaults to the CID. Each `Attachment` has a `Name` and `Data`, with
`ContentType` defaulting to `application/octet-stream`.
