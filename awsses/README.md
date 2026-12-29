# Amazon SES v2

`awsses` prepares and signs one `sesv2.SendEmailInput`, invokes a caller-supplied durable boundary, and makes one application submission. It uses the AWS SDK for Go v2. The caller supplies a trusted `aws.Config` with a region and credentials provider; the AWS standard credential chain, including workload roles, can be configured by the host. Credentials and provider configuration are never stored by this package. Credential discovery may use the network and happens before the submission boundary. No credentials are resolved when constructing the client.

```go
client, err := awsses.New(awsses.Options{Config: cfg, Timeout: 20 * time.Second})
// Handle err, and give ctx an overall deadline covering credential resolution.
result, err := client.Send(ctx, input, func(ctx context.Context) error {
    return recordSubmitting(ctx) // Commit durable intent before returning nil.
})
// Handle the callback error; otherwise persist and handle result.State.
```

`Accepted` includes the SES message ID (1–256 printable non-whitespace ASCII characters) and means SES accepted the request, not that mail was delivered. `Rejected` is limited to known structured rejection responses; `Throttled` indicates HTTP 429. `NotSubmitted` means the durable boundary was not crossed. Once crossed, unrecognized responses and all transport failures are `Unknown`, including connection failures. The caller must quarantine and reconcile unknown sends rather than automatically retry or fall back; SES cannot guarantee that an acknowledgement lost in transit means the message was not accepted. Callback errors are returned unchanged so callers can handle durable-store failures. SDK and transport errors are not returned or logged, as they may contain credentials or message content. Receipt IDs and callback errors are caller-owned data and may be sensitive.

The SDK's retryer is disabled, redirects are refused, and request replay through `GetBody` is disabled. Requests are limited to 2 MiB and replies to 16 KiB. An oversized, unreadable or malformed success response is unknown. A 429 remains throttled even if its response body cannot be read. The timeout covers the entire operation, including credential resolution, signing, the durable callback and the SES request. Credential providers and the callback must honor context cancellation. The 2 MiB bound applies to the serialized HTTP request; callers must separately bound input before SDK serialization allocates it. The default transport follows Go's system proxy settings. The caller owns deployment network, proxy, DNS and credential-provider policy, including metadata access. The package permits only HTTPS regional `email.<region>.amazonaws.com` and `email.<region>.amazonaws.com.cn` endpoints; custom endpoints and other AWS partitions are not supported. Injected transports are trusted and must honor the standard `http.RoundTripper` contract.

SES requires a region-specific verified sender and applicable IAM permission; sandbox accounts have further sending restrictions. See [SendEmail](https://docs.aws.amazon.com/ses/latest/APIReference-V2/API_SendEmail.html), [credentials](https://docs.aws.amazon.com/sdk-for-go/v2/developer-guide/configure-gosdk.html), and [SES errors](https://docs.aws.amazon.com/ses/latest/dg/troubleshoot-error-messages.html). No delivery event or webhook handling is included.

## Message fields

`Client.SendMessage(ctx, message, beforeSubmit)` accepts a bounded `awsses.Message`.
Plain text and HTML use the SDK's simple content. Custom headers or files switch
to raw MIME. The 2 MiB wire limit includes Base64 expansion. SES may replace the
[Message-ID and Date headers](https://docs.aws.amazon.com/ses/latest/dg/header-fields.html).
Use the returned provider receipt for correlation. Existing `Client.Send` calls
continue to accept SDK input.

Use `ReplyTo` for one mailbox. `Headers` accepts `List-Unsubscribe`, `List-Unsubscribe-Post`,
`Message-ID`, `In-Reply-To` and `References`. Each may appear once. A `Reply-To` header
can supply the reply address when `ReplyTo` is empty. Header injection and duplicate
names fail before the callback.

Supply up to 16 files in total. Each `InlineAsset` needs a unique bare `CID`, an image
`ContentType` and `Data`. Reference it in HTML as `cid:logo` for a CID of `logo`. The
optional `Name` defaults to the CID. Each `Attachment` has a `Name` and `Data`, with
`ContentType` defaulting to `application/octet-stream`.
