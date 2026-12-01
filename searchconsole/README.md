# Search Console page queries

`searchconsole` reads top web-search queries for one canonical page in a Google
Search Console URL-prefix property. It extracts the existing Pressprout CLI
transport; the host still authorizes the page and acquires its OAuth access token.

Create a client with `New(Options{AccessToken: token, Timeout: 20*time.Second})`,
then call `QueryPage` with the exact property, page, inclusive Pacific-calendar
date range and a row limit from 1 to 1,000. The property must end in `/`; the page
must belong to that same scheme, authority and URL prefix. The client always
requests final web data grouped by query, aggregated by page and filtered to the
exact page. It does not implement Domain properties, other report dimensions,
pagination, OAuth refresh, site verification or account connection management.

There is one POST to the fixed `www.googleapis.com` HTTPS API, no redirects or
application retries, a caller deadline of at most one minute, a 64 KiB request
limit and a 16 MiB response limit. URLs are bounded to 4,096 bytes and returned
query labels to 4,096 Unicode characters. Errors omit credentials, URLs, query
text and provider bodies. A `StatusError` exposes only the HTTP status. An
injected transport is trusted; the fixed authority does not constrain its DNS or
dialer behavior. Results are private operator data and should not enter logs.

Google's [query reference](https://developers.google.com/webmaster-tools/v1/searchanalytics/query)
describes authorization scopes, page aggregation, date boundaries and the
provider's incomplete top-row reporting. This package does not promise every
search query or a complete traffic export. Tests use synthetic transport
responses and do not connect a Google account.
