package measurement

import (
	"bytes"
	"testing"
)

func TestScriptReturnsDetachedBytes(t *testing.T) {
	first, second := Script(), Script()
	if len(first) == 0 || !bytes.Equal(first, second) {
		t.Fatal("missing runtime")
	}
	first[0] ^= 0xff
	if bytes.Equal(first, Script()) {
		t.Fatal("caller changed embedded runtime")
	}
}
