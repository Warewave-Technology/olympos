package main

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/Warewave-Technology/olympos/internal/runner"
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
		if err == nil || !strings.Contains(err.Error(), "<<<") || !strings.Contains(err.Error(), "sudo -u olympos-runner olympos-runner enroll") {
			t.Errorf("parseToken(%q) = %v, want an error that says to pass the token with <<<, as the runner's user", in, err)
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

// An expired or damaged identity exits with EX_CONFIG (78), which the unit
// does not restart (RestartPreventExitStatus=78); a flag error with 2,
// anything else with 1.
func TestExitCode(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want int
	}{
		{fmt.Errorf("%w (expired 2026-01-01T00:00:00Z)", runner.ErrCertExpired), 78},
		{fmt.Errorf("%w (identity.pem: bad)", runner.ErrIdentityDamaged), 78},
		{usageError{errors.New("flag")}, 2},
		{errors.New("dial: refused"), 1},
		{fmt.Errorf("%w: run the install command", runner.ErrNotEnrolled), 1},
	} {
		if got := exitCode(tc.err); got != tc.want {
			t.Errorf("exitCode(%v) = %d, want %d", tc.err, got, tc.want)
		}
	}
	unit, err := os.ReadFile("../../deploy/runner/olympos-runner.service")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(unit), "\nRestartPreventExitStatus=78\n") {
		t.Error("the unit restarts a runner whose identity is expired or damaged")
	}
}
