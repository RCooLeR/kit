# Direct recipient delivery

`directmail` sends one caller-composed MIME message directly to the recipient's
public MX servers on TCP port 25. It needs no SMTP account or installed MTA. The
host application owns composition, durable queues, idempotency, reset-link expiry,
sender identity and the decision to retry or reconcile an uncertain send.

```go
client, err := directmail.New(directmail.Options{
    HelloName: "sender.example.org",
})
if err != nil {
    return err
}
result, err := client.Send(ctx, directmail.Message{
    From: "notices@example.org",
    To: "recipient@example.net",
    Data: composedMIME,
}, func(ctx context.Context) error {
    return queue.MarkSubmissionStarted(ctx, intentID)
})
```

`HelloName` is a valid ASCII DNS name supplied by the host; it can use the sender
domain. A trusted injected resolver or dialer must honor contexts; the host's
durable callback must do so too. The standard resolver and dialer are used when no
replacements are provided. The standard resolver is asked for fully qualified
names, so the host's DNS search list never applies; an injected resolver receives
names without a trailing dot.

## Time budgets

| Option | Default | Covers |
| --- | --- | --- |
| `Timeout` | 20 s, at most 10 min | The whole `Send`: DNS, all connections, TLS, message writes, the callback and the final reply. |
| `EndpointTimeout` | 12 s | One destination up to the callback: connecting (never more than 4 s of it), greeting, TLS, envelope and message bytes. |

`EndpointTimeout` never extends `Timeout`. Once the message is written, the callback
and the wait for the final reply have all that is left of `Timeout`. Some servers
hold back their greeting for several seconds, and some answer the end of the
message only after filtering it; [RFC 5321 section
4.5.3.2](https://www.rfc-editor.org/rfc/rfc5321#section-4.5.3.2) allows them up to
ten minutes for the latter. A reply that comes too late leaves the send `Unknown`, so
a host that can wait should raise `Timeout`, keeping its own context deadline and
queue lease comfortably longer. With the defaults, one server that accepts the
connection and then says nothing leaves about eight seconds for the next.

The client accepts one bare ASCII sender and recipient with DNS domains, and up
to **2 MiB** of already allocated MIME bytes. A carriage return outside CRLF is
refused, because a server that reads it as a line end could be made to end the
message early. The client uses no authentication and
requires STARTTLS with TLS 1.2 or later and a valid certificate for the selected
MX hostname. `RootCAs` can supply trusted roots; there is no switch to disable
certificate verification or send in plaintext. The complete SMTP response stream,
including TLS records, is capped at 512 KiB to bound hostile greetings and replies.

MX lookup follows [RFC 5321 section 5](https://www.rfc-editor.org/rfc/rfc5321#section-5):
lower preference values go first and equal preferences are randomized. A missing
MX set permits implicit MX delivery to the recipient domain's A/AAAA addresses;
a temporary MX lookup failure does not. A [null MX](https://www.rfc-editor.org/rfc/rfc7505)
rejects the attempt. DNS answers are limited to sixteen MX records and sixteen
addresses per MX, with at most thirty-two connection attempts overall. Oversized
answers are refused without truncating them. Duplicate destinations are skipped.

Every selected destination is resolved once and the connection is pinned to an
explicit validated public IP, while TLS verifies the original MX DNS name.
Private, loopback, link-local, unspecified, multicast, reserved and documentation
addresses are rejected, as are IPv4-mapped IPv6, NAT64 and 6to4 destinations.
An answer mixing public and nonpublic IPs rejects that host. Other MX hosts may
still be tried. The dialer never receives a hostname or a configurable port.

Before submission, transient network, TLS and SMTP 4xx failures may advance to
another address or MX. Explicit SMTP 5xx stops the attempt. An unusable secondary
host's DNS answer cannot turn an earlier temporary connection failure into a
permanent failure. The durable callback runs immediately before the SMTP DATA
terminator, after the MIME bytes are written. Once it runs, this call never tries
another destination, even for an explicit final 4xx rejection. Its own error is
returned unchanged; all other outcomes return a redacted `Result` and nil error.

| State | Evidence and host action |
| --- | --- |
| `Accepted` | The recipient MTA acknowledged DATA with SMTP 250. This does not establish inbox placement or reading. |
| `Rejected` | An explicit SMTP 5xx, null MX or unusable public destination rejected this attempt. |
| `Transient` | A temporary DNS/network/TLS failure or SMTP 4xx permits a later host-controlled attempt. |
| `NotSubmitted` | Invalid input prevented network delivery, or the host callback aborted it. |
| `Unknown` | DATA may have been accepted, but acknowledgement was absent or malformed. Hold for reconciliation; do not blindly resend. |

`Result.Code` is a stable category such as `dns_mx`, `unsafe_address`,
`tls_certificate`, `smtp_recipient` or `smtp_ack_lost`; it never contains addresses,
hostnames, DNS details, server response text or message content. `SMTPCode` is the
numeric 4xx/5xx reply when present, or 250 for acceptance. `Code` identifies the
stage even for definite final rejection, so a `smtp_ack_lost` stage with a numeric
451 is a confirmed temporary refusal, not `Unknown`.

This is a submission primitive, not a complete MTA. It implements no local spool,
DKIM signing, delivery-status notifications, bounce mailbox, MTA-STS, DANE, DNSSEC,
IMAP or outbound proxy. Verified STARTTLS protects this SMTP hop; it does not
authenticate the MX DNS answer or later hops. Server operators still need outbound
TCP 25, suitable DNS and sender authentication/reputation. Some hosts block SMTP;
some recipient MTAs offer no usable verified STARTTLS or reject the sender. Mail
can fail entirely and is not guaranteed to reach even a spam folder.

Tests use fake DNS and in-memory SMTP/TLS connections. They do not query public
DNS, contact recipient mail servers or send live email.
