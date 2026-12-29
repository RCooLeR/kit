package kit_test

import (
	"testing"

	"github.com/RCooLeR/kit/mailgun"
	"github.com/RCooLeR/kit/sendgrid"
)

// Existing clients may distinguish providers by the public message type.
func TestDistinctMessageTypes(t *testing.T) {
	provider := func(m any) string {
		switch m.(type) {
		case mailgun.Message:
			return "mailgun"
		case sendgrid.Message:
			return "sendgrid"
		default:
			return ""
		}
	}
	if provider(mailgun.Message{Text: "hello"}) != "mailgun" || provider(sendgrid.Message{Text: "hello"}) != "sendgrid" {
		t.Fatal("message types no longer identify the two providers")
	}
}
