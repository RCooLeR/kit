# SMTP relay

Create a client with `smtpmail.New(smtpmail.Options{Address: "relay.example:587", Mode: "starttls"})`.
The `implicit` mode starts TLS before the greeting. Both modes verify the server name
and require TLS 1.2 or newer. The optional `RootCAs` pool replaces the system roots.
Authentication uses PLAIN only over TLS. Mode `plain` requires an explicit
`AllowLocalPlaintext`, a literal loopback IP and no credentials.

`Client.Send` takes a `Message` with bare sender and recipient addresses, a subject and
text or HTML. A configured `FromAddress` overrides the visible sender. Set
`MatchReturnPath` to use it for the SMTP envelope too. The default timeout is 20 seconds.
The MIME message is limited to 2 MiB and all incoming bytes to 512 KiB.

The callback persists intent immediately before the final DATA dot. Its error closes
the connection without submitting. `Accepted` means a 250 acknowledgement. A 4xx
reply is `Transient`, a 5xx reply is `Rejected`, and loss of the final acknowledgement
is `Unknown`. Reconcile uncertain outcomes before retrying.

Use `ReplyTo` for one mailbox. `Headers` accepts `List-Unsubscribe`, `List-Unsubscribe-Post`,
`Message-ID`, `In-Reply-To` and `References`. Each may appear once. A `Reply-To` header
can supply the reply address when `ReplyTo` is empty. Header injection and duplicate
names fail before the callback.

Supply up to 16 files in total. Each `InlineAsset` needs a unique bare `CID`, an image
`ContentType` and `Data`. Reference it in HTML as `cid:logo` for a CID of `logo`. The
optional `Name` defaults to the CID. Each `Attachment` has a `Name` and `Data`, with
`ContentType` defaulting to `application/octet-stream`.
