package email

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// clip cuts at a character boundary, never inside a UTF-8 sequence.
func TestClip(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"short", "short"},
		{strings.Repeat("ü", 10), strings.Repeat("ü", 4) + "…"},
		{"a\r\nb\x00\xff", "a  b "},
		{"ab\r\ncd\x00\xffe", "ab  …"},
	} {
		got := clip(c.in, 5)
		if got != c.want || !utf8.ValidString(got) {
			t.Errorf("clip(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}
