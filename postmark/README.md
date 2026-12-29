# Postmark

Configure `postmark.Options` with a deployment-owned `ServerToken`, `MessageStream` and
`Timeout`. `Client.Send` uses the [single-message API](https://postmarkapp.com/developer/api/email-api)
at `https://api.postmarkapp.com/email`. Open and link tracking are disabled. Acceptance
requires HTTP 200, error code zero and a nonzero UUID. HTTP 429 and explicit maintenance
(503 with code 100) are `Throttled`.

The caller supplies a positive timeout, bounds input allocations and persists the
submission in `beforeSubmit(ctx)`. The callback runs immediately before the HTTP
attempt. An error stops submission and is returned unchanged. The client limits the
encoded request to 2 MiB and the reply to 16 KiB, refuses redirects and makes one
attempt. Any injected transport must honor the context and must not retry.

`NotSubmitted` is safe to correct before trying again. `Rejected` means a definite
refusal. Reconcile `Unknown` results before retrying. Treat `Result.MessageID` as
private. Provider acceptance does not establish delivery.

Use `ReplyTo` for one mailbox. `Headers` accepts `List-Unsubscribe`, `List-Unsubscribe-Post`,
`Message-ID`, `In-Reply-To` and `References`. Each may appear once. A `Reply-To` header
can supply the reply address when `ReplyTo` is empty. Header injection and duplicate
names fail before the callback.

Supply up to 16 files in total. Each `InlineAsset` needs a unique bare `CID`, an image
`ContentType` and `Data`. Reference it in HTML as `cid:logo` for a CID of `logo`. The
optional `Name` defaults to the CID. Each `Attachment` has a `Name` and `Data`, with
`ContentType` defaulting to `application/octet-stream`.
