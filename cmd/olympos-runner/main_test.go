package main

import (
	"os"
	"strings"
	"testing"
)

func TestParseToken(t *testing.T) {
	for in, want := range map[string]string{
		"olyr_abc\n":       "olyr_abc",
		"  olyr_abc  \r\n": "olyr_abc",
		"olyr_abc":         "olyr_abc",
		"olyr_abc\nmore":   "olyr_abc",
	} {
		got, err := parseToken(strings.NewReader(in))
		if err != nil || got != want {
			t.Errorf("parseToken(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"", "\n", "   \n"} {
		_, err := parseToken(strings.NewReader(in))
		if err == nil || !strings.Contains(err.Error(), "<<<") {
			t.Errorf("parseToken(%q) = %v, want an error that says to pass the token with <<<", in, err)
		}
	}
}

func TestReadTokenRefusesTerminal(t *testing.T) {
	// /dev/null is a character device, as a terminal is.
	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Skip(err)
	}
	defer f.Close()
	if _, err := readToken(f); err == nil || !strings.Contains(err.Error(), "<<<") {
		t.Fatalf("readToken = %v", err)
	}
}

func TestEnrollRefusesRoot(t *testing.T) {
	old := geteuid
	t.Cleanup(func() { geteuid = old })
	geteuid = func() int { return 0 }
	err := enrollCmd([]string{"--server", "gw.test:8443", "--ca", "Zm9v"})
	if err == nil || !strings.Contains(err.Error(), "sudo -u olympos-runner") {
		t.Fatalf("enroll as root: err = %v, want the sudo -u hint", err)
	}
	geteuid = func() int { return 1000 }
	if err := refuseRoot(geteuid()); err != nil {
		t.Fatalf("non-root refused: %v", err)
	}
}
