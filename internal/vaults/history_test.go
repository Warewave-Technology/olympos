package vaults

import "testing"

func TestWriterName(t *testing.T) {
	for _, tc := range []struct{ display, upn, subject, want string }{
		{"Mia Maker", "mia@contoso.com", "sub-1", "Mia Maker"},
		{"", "mia@contoso.com", "sub-1", "mia@contoso.com"},
		{"  ", "", "sub-1", "sub-1"},
		{"", "", "", ""},
	} {
		if got := writerName(tc.display, tc.upn, tc.subject); got != tc.want {
			t.Fatalf("writerName(%q, %q, %q) = %q, want %q", tc.display, tc.upn, tc.subject, got, tc.want)
		}
	}
}
