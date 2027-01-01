package smtpmail

import (
	"errors"
	"net/smtp"
	"slices"
)

type xoauth2Auth struct{ host, user, token string }

func (a *xoauth2Auth) Start(s *smtp.ServerInfo) (string, []byte, error) {
	if !s.TLS || s.Name != a.host || !slices.Contains(s.Auth, "XOAUTH2") {
		return "", nil, errors.New("SMTP XOAUTH2 unavailable")
	}
	return "XOAUTH2", []byte("user=" + a.user + "\x01auth=Bearer " + a.token + "\x01\x01"), nil
}
func (*xoauth2Auth) Next(_ []byte, more bool) ([]byte, error) {
	// A failed XOAUTH2 exchange needs an empty response to receive the final status.
	if more {
		return []byte{}, nil
	}
	return nil, nil
}
