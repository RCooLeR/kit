package searchconsole

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type transportFunc func(*http.Request) (*http.Response, error)

func (f transportFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func queryFixture() PageQuery {
	return PageQuery{Property: "https://news.example/", Page: "https://news.example/uk/%D0%BF%D0%BE%D1%88%D1%83%D0%BA", StartDate: "2026-03-01", EndDate: "2026-03-31", Limit: 5}
}

func clientFixture(t *testing.T, transport http.RoundTripper) *Client {
	t.Helper()
	c, err := New(Options{AccessToken: "PRIVATE-TOKEN", Timeout: time.Second, Transport: transport})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestQueryPageContract(t *testing.T) {
	query := queryFixture()
	calls := 0
	c := clientFixture(t, transportFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Method != http.MethodPost || r.URL.String() != "https://www.googleapis.com/webmasters/v3/sites/https%3A%2F%2Fnews.example%2F/searchAnalytics/query" ||
			r.Header.Get("Authorization") != "Bearer PRIVATE-TOKEN" || r.Header.Get("Content-Type") != "application/json" {
			t.Fatal("incorrect fixed provider request")
		}
		var body struct {
			StartDate, EndDate, Type, DataState, AggregationType string
			Dimensions                                           []string
			RowLimit                                             int
			DimensionFilterGroups                                []struct {
				Filters []struct{ Dimension, Operator, Expression string }
			}
		}
		if json.NewDecoder(r.Body).Decode(&body) != nil || body.StartDate != query.StartDate || body.EndDate != query.EndDate || body.Type != "web" || body.DataState != "final" || body.AggregationType != "byPage" || body.RowLimit != 5 || len(body.Dimensions) != 1 || body.Dimensions[0] != "query" || len(body.DimensionFilterGroups) != 1 || len(body.DimensionFilterGroups[0].Filters) != 1 {
			t.Fatal("incorrect page query")
		}
		filter := body.DimensionFilterGroups[0].Filters[0]
		if filter.Dimension != "page" || filter.Operator != "equals" || filter.Expression != query.Page {
			t.Fatal("lost exact page filter")
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"responseAggregationType":"byPage","rows":[{"keys":["що таке Pressprout"],"clicks":3,"impressions":12,"ctr":0.25,"position":4.5}],"futureField":true}`))}, nil
	}))
	rows, err := c.QueryPage(t.Context(), query)
	if err != nil || calls != 1 || len(rows) != 1 || rows[0] != (QueryRow{"що таке Pressprout", 3, 12, 0.25, 4.5}) {
		t.Fatalf("unexpected rows: %+v, %v", rows, err)
	}
}

func TestInvalidQueriesDoNotSend(t *testing.T) {
	if _, err := new(Client).QueryPage(t.Context(), queryFixture()); !errors.Is(err, ErrConfiguration) {
		t.Fatal("zero client did not reject configuration", err)
	}
	c := clientFixture(t, transportFunc(func(*http.Request) (*http.Response, error) { t.Fatal("invalid input sent"); return nil, nil }))
	for _, mutate := range []func(*PageQuery){
		func(q *PageQuery) { q.Property = "sc-domain:news.example" },
		func(q *PageQuery) { q.Property = "https://news.example" },
		func(q *PageQuery) { q.Property = "https://news.example/?" },
		func(q *PageQuery) { q.Page = "https://elsewhere.example/page" },
		func(q *PageQuery) { q.Page = "https://news.example:444/page" },
		func(q *PageQuery) {
			q.Property = "https://news.example/blog/"
			q.Page = "https://news.example/blogger/page"
		},
		func(q *PageQuery) { q.Page += "#" },
		func(q *PageQuery) { q.Page += "?secret=a b" },
		func(q *PageQuery) { q.Page = "https://user:secret@news.example/" },
		func(q *PageQuery) { q.Page = "https://news.example/" + strings.Repeat("a", 4096) },
		func(q *PageQuery) { q.StartDate = "2026-03-32" },
		func(q *PageQuery) { q.StartDate = "2026-04-01" },
		func(q *PageQuery) { q.Limit = 0 },
		func(q *PageQuery) { q.Limit = MaxRows + 1 },
	} {
		q := queryFixture()
		mutate(&q)
		if _, err := c.QueryPage(t.Context(), q); !errors.Is(err, ErrQuery) {
			t.Fatalf("expected query refusal: %v", err)
		}
	}
	//lint:ignore SA1012 Exercise defensive rejection of an invalid caller context.
	//nolint:staticcheck // Exercise defensive rejection of an invalid caller context.
	if _, err := c.QueryPage(nil, queryFixture()); !errors.Is(err, ErrQuery) {
		t.Fatal(err)
	}
	for _, token := range []string{"", "private\nkey", "private key", strings.Repeat("a", (16<<10)+1)} {
		if _, err := New(Options{AccessToken: token, Timeout: time.Second}); !errors.Is(err, ErrConfiguration) {
			t.Fatal("invalid token accepted")
		}
	}
	for _, timeout := range []time.Duration{0, -1, time.Minute + 1} {
		if _, err := New(Options{AccessToken: "token", Timeout: timeout}); !errors.Is(err, ErrConfiguration) {
			t.Fatal("invalid deadline accepted")
		}
	}
}

func TestResponseValidationAndBounds(t *testing.T) {
	for _, body := range []string{
		`{"responseAggregationType":"byProperty"}`,
		`{"responseAggregationType":"byPage","responseAggregationType":"byPage"}`,
		`{"responseAggregationType":"byPage","rows":[{"keys":["private-query"],"clicks":1}]}`,
		`{"responseAggregationType":"byPage","rows":[{"keys":["q"],"clicks":-1,"impressions":2,"ctr":0,"position":0}]}`,
		`{"responseAggregationType":"byPage","rows":[{"keys":["q"],"clicks":1,"impressions":2,"ctr":1.1,"position":0}]}`,
		`{"responseAggregationType":"byPage","rows":[{"keys":["q"],"clicks":1e999,"impressions":2,"ctr":0,"position":0}]}`,
		`{"responseAggregationType":"byPage","rows":[{"keys":["q","unexpected"],"clicks":1,"impressions":2,"ctr":0,"position":0}]}`,
		`{"responseAggregationType":"byPage","rows":[{"keys":["` + strings.Repeat("界", 4097) + `"],"clicks":1,"impressions":2,"ctr":0,"position":0}]}`,
		`{"responseAggregationType":"byPage","rows":[{},{},{},{},{},{}]}`,
		`not-json PRIVATE-TOKEN`,
	} {
		c := clientFixture(t, transportFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
		}))
		if _, err := c.QueryPage(t.Context(), queryFixture()); !errors.Is(err, ErrResponse) {
			t.Fatalf("invalid report accepted: %v", err)
		}
	}
	c := clientFixture(t, transportFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"responseAggregationType":"byPage"}`))}, nil
	}))
	if rows, err := c.QueryPage(t.Context(), queryFixture()); err != nil || rows == nil || len(rows) != 0 {
		t.Fatal("empty report contract", err)
	}
	c = clientFixture(t, transportFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(strings.Repeat("x", maxResponseBytes+1)))}, nil
	}))
	if _, err := c.QueryPage(t.Context(), queryFixture()); !errors.Is(err, ErrUnavailable) {
		t.Fatal("response bound", err)
	}
}

type failingBody struct{ closed bool }

func (*failingBody) Read([]byte) (int, error) {
	return 0, errors.New("PRIVATE-TOKEN provider read detail")
}
func (b *failingBody) Close() error { b.closed = true; return nil }

func TestFailuresNeverRetryOrLeak(t *testing.T) {
	for _, status := range []int{302, 401, 403, 429, 500} {
		calls := 0
		c := clientFixture(t, transportFunc(func(*http.Request) (*http.Response, error) {
			calls++
			return &http.Response{StatusCode: status, Header: http.Header{"Location": []string{"https://private.example/"}}, Body: io.NopCloser(strings.NewReader("PRIVATE-TOKEN"))}, nil
		}))
		_, err := c.QueryPage(t.Context(), queryFixture())
		var failure *StatusError
		if !errors.As(err, &failure) || failure.Code != status || calls != 1 || strings.Contains(err.Error(), "PRIVATE") {
			t.Fatalf("status/redirect contract: %v", err)
		}
	}
	body := &failingBody{}
	c := clientFixture(t, transportFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: body}, nil
	}))
	if _, err := c.QueryPage(t.Context(), queryFixture()); !errors.Is(err, ErrUnavailable) || !body.closed {
		t.Fatal("body error was not bounded/redacted/closed", err)
	}
	c = clientFixture(t, transportFunc(func(*http.Request) (*http.Response, error) { return nil, errors.New("PRIVATE-TOKEN transport detail") }))
	if _, err := c.QueryPage(t.Context(), queryFixture()); !errors.Is(err, ErrUnavailable) {
		t.Fatal("transport error escaped", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	c = clientFixture(t, transportFunc(func(*http.Request) (*http.Response, error) { t.Fatal("cancelled request sent"); return nil, nil }))
	if _, err := c.QueryPage(ctx, queryFixture()); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	c, err := New(Options{AccessToken: "token", Timeout: 10 * time.Millisecond, Transport: transportFunc(func(r *http.Request) (*http.Response, error) { <-r.Context().Done(); return nil, r.Context().Err() })})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.QueryPage(t.Context(), queryFixture()); !errors.Is(err, ErrUnavailable) {
		t.Fatal("deadline not enforced", err)
	}
}
