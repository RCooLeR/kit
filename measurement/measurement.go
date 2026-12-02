// Package measurement embeds a consent-gated browser measurement runtime.
package measurement

import _ "embed"

//go:embed runtime.js
var runtime []byte

// Script returns a detached copy of the first-party browser runtime.
func Script() []byte { return append([]byte(nil), runtime...) }
