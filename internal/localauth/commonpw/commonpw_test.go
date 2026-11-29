package commonpw

import (
	"sort"
	"testing"
	"unicode/utf8"
)

// The list is the one the design names: 100,000 sorted entries the length
// rule could otherwise let through.
func TestList(t *testing.T) {
	if Len() != 100_000 {
		t.Fatalf("%d entries, want 100000", Len())
	}
	if !sort.StringsAreSorted(list) {
		t.Fatal("the list must be sorted for the binary search")
	}
	for _, w := range list {
		if n := utf8.RuneCountInString(w); n < 14 || n > 128 {
			t.Fatalf("%q: %d characters", w, n)
		}
	}
	for _, w := range []string{"passwordpassword", "1qaz2wsx3edc4rfv", "qwertyuiopasdfghjkl"} { // gitleaks:allow (common passwords the list must hold)
		if !Contains(w) {
			t.Errorf("%q must be on the list", w)
		}
	}
	if Contains("correct horse battery staple olympos") {
		t.Error("a passphrase of its own is not on the list")
	}
}
