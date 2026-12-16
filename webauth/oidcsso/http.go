package oidcsso

import (
	"errors"
	"io"
	"net/http"
)

// Keep this below oauth2's 1 MiB token response read limit so the oversize error reaches it too.
const maxProviderResponseBytes = 512 << 10

var errProviderResponseTooLarge = errors.New("OpenID Connect response exceeds its size limit")

type providerTransport struct{ http.RoundTripper }

func (t providerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	response, err := t.RoundTripper.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	if response.Body == nil {
		return response, nil
	}
	if response.ContentLength > maxProviderResponseBytes {
		_ = response.Body.Close() // The size limit is the error worth reporting.
		return nil, errProviderResponseTooLarge
	}
	// The default transport decompresses gzip before exposing the response body.
	response.Body = &providerBody{
		LimitedReader: io.LimitedReader{R: response.Body, N: maxProviderResponseBytes + 1},
		Closer:        response.Body,
	}
	return response, nil
}

type providerBody struct {
	io.LimitedReader
	io.Closer
}

func (b *providerBody) Read(p []byte) (int, error) {
	n, err := b.LimitedReader.Read(p)
	if b.N == 0 {
		return n, errProviderResponseTooLarge
	}
	return n, err
}
