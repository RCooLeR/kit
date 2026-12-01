// Package searchconsole reads bounded top-query reports for one page in a
// Google Search Console URL-prefix property. Authorization remains host-owned.
package searchconsole

import (
	"context"
	"encoding/json/v2"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/RCooLeR/kit/httpclient"
)

const (
	// MaxRows is the maximum number of top-query rows accepted per page report.
	MaxRows          = 1000
	maxRequestBytes  = 64 << 10
	maxResponseBytes = 16 << 20
)

// Errors contain no token, property, page URL, provider body or transport detail.
var (
	ErrConfiguration = errors.New("searchconsole: invalid configuration")
	ErrQuery         = errors.New("searchconsole: invalid page query")
	ErrUnavailable   = errors.New("searchconsole: request unavailable")
	ErrResponse      = errors.New("searchconsole: invalid page report")
)

// StatusError retains only the HTTP status returned by the fixed provider.
type StatusError struct{ Code int }

func (e *StatusError) Error() string {
	return "searchconsole: provider returned HTTP " + strconv.Itoa(e.Code)
}

// Options uses an already acquired OAuth access token. The host owns refresh,
// rotation and scopes. Transport is trusted and must not add automatic retries.
type Options struct {
	AccessToken string
	Timeout     time.Duration
	Transport   http.RoundTripper
}

// Client holds immutable credentials and bounded HTTP policy.
type Client struct {
	token string
	http  *httpclient.Client
}

// New validates settings without making a network request.
func New(options Options) (*Client, error) {
	if len(options.AccessToken) == 0 || len(options.AccessToken) > 16<<10 || options.Timeout <= 0 || options.Timeout > time.Minute {
		return nil, ErrConfiguration
	}
	for _, r := range options.AccessToken {
		if r < 0x21 || r > 0x7e {
			return nil, ErrConfiguration
		}
	}
	client, err := httpclient.New(httpclient.Options{
		Transport: options.Transport, Timeout: options.Timeout,
		MaxRequestBytes: maxRequestBytes, MaxResponseBytes: maxResponseBytes,
		Destination: func(u *url.URL) bool { return u.Scheme == "https" && u.Host == "www.googleapis.com" },
	})
	if err != nil {
		return nil, ErrConfiguration
	}
	return &Client{token: options.AccessToken, http: client}, nil
}

// PageQuery selects a canonical page under a URL-prefix property ending in /.
// Dates are inclusive calendar dates in Google's Pacific reporting timezone.
// Domain properties, pagination and non-web report types are not implemented.
type PageQuery struct {
	Property  string
	Page      string
	StartDate string
	EndDate   string
	Limit     int
}

// QueryRow contains one provider-returned search query and its page metrics.
// Google returns top rows, not an exhaustive or complete traffic export.
type QueryRow struct {
	Query       string
	Clicks      float64
	Impressions float64
	CTR         float64
	Position    float64
}

func queryURL(raw string) (*url.URL, bool) {
	if len(raw) == 0 || len(raw) > 4096 || !utf8.ValidString(raw) || strings.ContainsAny(raw, "#\r\n\t") {
		return nil, false
	}
	for _, r := range raw {
		if r <= 0x20 || r == 0x7f {
			return nil, false
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.String() != raw || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" ||
		u.User != nil || u.Opaque != "" {
		return nil, false
	}
	return u, true
}

func validQuery(query PageQuery) bool {
	property, ok := queryURL(query.Property)
	if !ok || property.RawQuery != "" || property.ForceQuery || !strings.HasSuffix(query.Property, "/") {
		return false
	}
	page, ok := queryURL(query.Page)
	if !ok || property.Scheme != page.Scheme || property.Host != page.Host || !strings.HasPrefix(query.Page, query.Property) {
		return false
	}
	start, err := time.Parse(time.DateOnly, query.StartDate)
	if err != nil || start.Format(time.DateOnly) != query.StartDate {
		return false
	}
	end, err := time.Parse(time.DateOnly, query.EndDate)
	return err == nil && end.Format(time.DateOnly) == query.EndDate && !end.Before(start) && query.Limit >= 1 && query.Limit <= MaxRows
}

// QueryPage performs one bounded read request; redirects and retries are disabled.
// The caller must authorize the selected property/page before calling it.
func (c *Client) QueryPage(ctx context.Context, query PageQuery) ([]QueryRow, error) {
	if c == nil || c.http == nil {
		return nil, ErrConfiguration
	}
	if ctx == nil || !validQuery(query) {
		return nil, ErrQuery
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	body, err := json.Marshal(map[string]any{
		"startDate": query.StartDate, "endDate": query.EndDate,
		"dimensions": []string{"query"}, "rowLimit": query.Limit,
		"type": "web", "dataState": "final", "aggregationType": "byPage",
		"dimensionFilterGroups": []map[string]any{{"filters": []map[string]string{{
			"dimension": "page", "operator": "equals", "expression": query.Page,
		}}}},
	})
	if err != nil {
		return nil, ErrQuery
	}
	reply, err := c.http.Do(ctx, httpclient.Request{
		Method: http.MethodPost,
		URL:    "https://www.googleapis.com/webmasters/v3/sites/" + url.QueryEscape(query.Property) + "/searchAnalytics/query",
		Header: http.Header{
			"Authorization": {"Bearer " + c.token}, "Content-Type": {"application/json"}, "Accept": {"application/json"},
		},
		Body: body,
	})
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, ErrUnavailable
	}
	if reply.StatusCode != http.StatusOK {
		return nil, &StatusError{Code: reply.StatusCode}
	}
	var result struct {
		Aggregation string `json:"responseAggregationType"`
		Rows        []struct {
			Keys        []string `json:"keys"`
			Clicks      *float64 `json:"clicks"`
			Impressions *float64 `json:"impressions"`
			CTR         *float64 `json:"ctr"`
			Position    *float64 `json:"position"`
		} `json:"rows"`
	}
	if json.Unmarshal(reply.Body, &result) != nil || result.Aggregation != "byPage" || len(result.Rows) > query.Limit {
		return nil, ErrResponse
	}
	rows := make([]QueryRow, 0, len(result.Rows))
	for _, row := range result.Rows {
		if len(row.Keys) != 1 || row.Keys[0] == "" || utf8.RuneCountInString(row.Keys[0]) > 4096 ||
			row.Clicks == nil || row.Impressions == nil || row.CTR == nil || row.Position == nil ||
			*row.Clicks < 0 || *row.Impressions < 0 || *row.CTR < 0 || *row.CTR > 1 || *row.Position < 0 {
			return nil, ErrResponse
		}
		rows = append(rows, QueryRow{row.Keys[0], *row.Clicks, *row.Impressions, *row.CTR, *row.Position})
	}
	return rows, nil
}
