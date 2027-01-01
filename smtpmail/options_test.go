package smtpmail

import (
	"strings"
	"testing"
)

func TestOptionBounds(t *testing.T) {
	base := Options{Address: "127.0.0.1:25", Mode: "implicit"}
	for _, change := range []func(*Options){
		func(o *Options) { o.AuthMode = "oauth" },
		func(o *Options) { o.MaxBytes = 16<<20 + 1 },
		func(o *Options) { o.BearerToken = "unexpected" },
		func(o *Options) {
			o.AuthMode = "xoauth2"
			o.Username = "user"
			o.BearerToken = strings.Repeat("x", 8193)
		},
		func(o *Options) {
			o.AuthMode = "xoauth2"
			o.Username = "user"
			o.BearerToken = "fixture"
			o.Mode = "plain"
			o.AllowLocalPlaintext = true
		},
	} {
		o := base
		change(&o)
		if _, err := New(o); err == nil {
			t.Fatal("invalid configuration accepted")
		}
	}
	m := Message{From: "a@example.test", To: "b@example.test", Text: "Hi"}
	for _, cc := range [][]string{{m.To}, {"invalid"}, {"c@example.test", "C@example.test"}} {
		m.Cc = cc
		if _, ok := m.PrepareSMTP(1024); ok {
			t.Fatal("bad Cc")
		}
	}
	m.Cc = nil
	m.Headers = []Header{{Name: "Auto-Submitted", Value: "yes"}}
	if _, ok := m.PrepareSMTP(1024); ok {
		t.Fatal("invalid auto-submitted")
	}
	m.Headers = nil
	if _, ok := m.MIMEWithLimit(50); ok {
		t.Fatal("oversized MIME")
	}
	m.Text = strings.Repeat("a", 2<<20)
	if _, ok := m.Prepare(true); ok {
		t.Fatal("default cap changed")
	}
	if _, ok := m.PrepareSMTP(4 << 20); !ok {
		t.Fatal("custom input cap")
	}
	if _, ok := m.MIMEWithLimit(4 << 20); !ok {
		t.Fatal("custom wire cap")
	}
}
