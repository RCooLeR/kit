# SparkPost

Configure `sparkpost.Options` with a deployment-owned `APIKey`, a `Timeout` and a
`Region` of `us` or `eu`. `Client.Send` submits one recipient through
[`/api/v1/transmissions`](https://developers.sparkpost.com/api/transmissions/) on
`api.sparkpost.com` or `api.eu.sparkpost.com` over HTTPS. Click and open tracking are
disabled. The inline image name in the transmitted request is its CID.

Acceptance requires a transmission ID and confirmation of exactly one accepted
recipient and zero rejections. The private transmission ID is returned in
`Result.MessageID`. HTTP 420 and 429 are `Throttled`.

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
