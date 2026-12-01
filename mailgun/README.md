# Mailgun transport

The package sends one message to a preconfigured Mailgun US, EU or AU HTTPS endpoint. It uses a deployment-owned API key and a single application attempt, with redirects disabled. An injected transport is trusted and must not retry. No network call occurs during construction.

Send serializes at most 2 MiB, reads at most 16 KiB from the response, accepts one recipient and at most 16 ordinary attachments, and invokes the host's durable submission callback immediately before the HTTP attempt. Callers must bound input allocations before passing them. Mailgun acceptance is confirmed only by HTTP 200 and an opaque printable ASCII ID of at most 256 bytes; protect this private identifier. Acceptance does not establish delivery.

An explicit provider rejection is Rejected, 420 or 429 is Throttled, and an ambiguous result after the callback is Unknown. Neither unknown outcomes nor application retries are automatically reconciled. Configuration and input failures before the callback are NotSubmitted. Provider bodies, addresses, credentials and transport errors are not returned as error strings. The callback error is returned to its caller.

The fixed authority does not constrain DNS or the deployment's dialer. Set network policy and secret rotation at the host. Domain sending keys can limit credentials to a specific sending domain. Mailgun describes its [message endpoint](https://documentation.mailgun.com/docs/mailgun/api-reference/send/mailgun/messages/post-v3--domain-name--messages) and [regional endpoints and rate limits](https://documentation.mailgun.com/docs/mailgun/api-reference/api-overview).
