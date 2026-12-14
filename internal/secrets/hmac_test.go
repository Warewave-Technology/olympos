package secrets

import (
	"bytes"
	"regexp"
	"testing"
)

// The fingerprint of a change item is bound to where the value goes (the
// v0.8 security review, finding 1) and has its own domain (finding 4).
func TestChangeItemFingerprint(t *testing.T) {
	f, err := NewFingerprinter(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	const vault, other = "0b7c8f4e-2a8b-4d6e-9f1a-3c5d7e9f1a2b", "5e6f7a8b-9c0d-4e1f-8a2b-3c4d5e6f7a8b"
	v := []byte("hunter2")
	fp := f.ChangeItemFingerprint(vault, "secret/", "app/db", "PASSWORD", v)
	if !regexp.MustCompile(`^hm:[0-9a-f]{4}·[0-9a-f]{4}·[0-9a-f]{4}$`).MatchString(fp) {
		t.Fatalf("bad fingerprint %q", fp)
	}
	for name, got := range map[string]string{
		"another vault": f.ChangeItemFingerprint(other, "secret/", "app/db", "PASSWORD", v),
		"another mount": f.ChangeItemFingerprint(vault, "kv/", "app/db", "PASSWORD", v),
		"another path":  f.ChangeItemFingerprint(vault, "secret/", "app/web", "PASSWORD", v),
		"another key":   f.ChangeItemFingerprint(vault, "secret/", "app/db", "API_KEY", v),
		"another value": f.ChangeItemFingerprint(vault, "secret/", "app/db", "PASSWORD", []byte("hunter3")),
		"unbound form":  f.Fingerprint(v),
	} {
		if got == fp {
			t.Errorf("%s gives the same fingerprint", name)
		}
	}
	if again := f.ChangeItemFingerprint(vault, "secret/", "app/db", "PASSWORD", []byte("hunter2")); again != fp {
		t.Fatal("not deterministic")
	}
	// It is the display form of Sum in the change-item domain over the
	// NUL-separated fields, so it shares no input with another domain.
	sum := f.Sum("change-item", []byte(vault+"\x00secret/\x00app/db\x00PASSWORD\x00hunter2"))
	if fp != "hm:"+sum[0:4]+"·"+sum[4:8]+"·"+sum[8:12] {
		t.Fatalf("not Sum(change-item, ...): %s vs %s", fp, sum[:12])
	}
	// The value is not copied or changed.
	if string(v) != "hunter2" {
		t.Fatal("value changed")
	}
}
