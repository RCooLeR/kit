# Bounded outbound HTTP

`httpclient` makes one bounded application attempt with caller-supplied destination
policy, transport and context. It limits buffered request and response bytes,
returns response status, cloned headers and content separately from redacted
errors, and never implements retry. A returned error does not mean a remote write was rejected:
providers can accept a write before an acknowledgement is lost. Keep provider
idempotency, reconciliation and retry decisions in the caller.

```go
client, err := httpclient.New(httpclient.Options{
    Timeout: 10 * time.Second, MaxRequestBytes: 64 << 10, MaxResponseBytes: 16 << 10,
    Destination: func(u *url.URL) bool { return u.Scheme == "https" && u.Hostname() == "api.example.org" },
})
if err != nil { return err }
result, err := client.Do(ctx, httpclient.Request{Method: "POST", URL: "https://api.example.org/events", Body: payload})
// Interpret result.StatusCode, result.Header, result.Body and err for the provider.
```

A policy sees the initial URL and eligible redirect targets. Only same-origin
redirects are eligible; origin includes scheme, host and port. The attempt may
follow explicitly allowed hops. Redirects are off by default; enabling them requires an explicit callback and hop limit. A rejected
redirect returns its 3xx response. Policies receive copies of URLs. Userinfo,
fragments and non-HTTP schemes are refused. A URL allowlist alone does not
prevent DNS rebinding, proxy abuse or private-network access: constrain the
transport and dialer for the application's threat model. A caller allowing
redirects must still check the method and path and decide whether credential
headers are appropriate. The helper clears `GetBody`, but an injected or
underlying transport can implement retries independently. Do not treat this as
an exactly-once delivery guarantee.

Errors are fixed categories, never raw URL, header, payload, provider body or
transport error strings. Context cancellation and deadline are returned as
context errors; timeouts and certificate failures have separate sentinels.
Response status and headers remain available on a body-read or size error. The
result headers, body and policy callbacks may receive sensitive data; handle
them accordingly. The response body limit does not limit response headers;
configure header bounds on the underlying transport.
Callers choose TLS, proxy, connection pools and dial restrictions through a
concurrent-safe `http.RoundTripper`, or accept the Go default transport. This
package does not store credentials, log requests, interpret status codes or own
an application's connection permissions.
