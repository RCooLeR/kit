package mcpxtest

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/RCooLeR/kit/mcpx"
)

func TestFindSecret(t *testing.T) {
	planted := "Zq9-planted-value-77"
	found := []string{
		`{"title":"x","note":"` + planted + `"}`,
		"-----BEGIN EC PRIVATE KEY-----\nMHcCAQEE...",
		"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJl",
		"postgres://app:pw@db.example.test:5432/app",
		"host=db.example.test password=pw dbname=app",
		"Authorization: Bearer abcdefgh12345678",
		`{"api_key":"k-123"}`,
		`{"access_token": "t"}`,
	}
	for _, text := range found {
		if FindSecret(text, planted) == "" {
			t.Errorf("FindSecret(%q) found nothing", text)
		}
	}
	clean := []string{
		`{"id":"0190a5e2-7b3c-7d4e-8f5a-1b2c3d4e5f60","title":"Рахунок до 30 листопада","url":"https://example.test/bills/7"}`,
		`{"has_key":true,"key_prefix":"hk_2a","problem_secret":"bot_token","token_count":3}`,
		// An API may name an identifier "token", as Herald does for its producers and apps.
		`{"token":"teamreports","display_name":"TeamReports"}`,
		"the password was changed yesterday",
		"short pw",
	}
	for _, text := range clean {
		if match := FindSecret(text, planted, "pw"); match != "" {
			t.Errorf("FindSecret(%q) = %q, want nothing", text, match)
		}
	}
}

func TestCallIncludesResourceAndMetadataInAll(t *testing.T) {
	server := mcpx.New(mcpx.Options{Name: "reports", Version: "test"})
	mcpx.AddTool(server, mcpx.Read("report", "Returns a report"),
		func(context.Context, *mcp.CallToolRequest, struct{}) (*mcp.CallToolResult, any, error) {
			return &mcp.CallToolResult{
				Meta: mcp.Meta{"marker": "metadata-fixture"},
				Content: []mcp.Content{&mcp.EmbeddedResource{Resource: &mcp.ResourceContents{
					URI: "file:///report.txt", MIMEType: "text/plain", Text: "resource-fixture",
				}}},
			}, nil, nil
		})
	result := Call(t, Connect(t, server), "report", struct{}{})
	for _, value := range []string{"metadata-fixture", "resource-fixture"} {
		if FindSecret(result.All(), value) == "" {
			t.Fatal("the complete result missed part of the wire response")
		}
	}
}

type diagnostics struct {
	testing.TB
	message string
}

func (d *diagnostics) Errorf(format string, args ...any) { d.message = fmt.Sprintf(format, args...) }
func (d *diagnostics) Fatalf(format string, args ...any) { d.message = fmt.Sprintf(format, args...) }

func TestTestDiagnosticsOmitSecretValues(t *testing.T) {
	const value = "fixture-43"
	result := Result{Structured: `{"marker":"` + value + `"}`}
	output := &diagnostics{TB: t}
	NoSecret(output, "report output", result.All(), value)
	if output.message == "" || strings.Contains(output.message, value) {
		t.Fatal("the secret check did not report a redacted failure")
	}
	var destination int
	output.message = ""
	result.Decode(output, &destination)
	if output.message == "" || strings.Contains(output.message, value) {
		t.Fatal("decoding did not report a redacted failure")
	}
}
