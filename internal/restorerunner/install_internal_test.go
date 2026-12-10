package restorerunner

import "testing"

// The install command names the .deb as the release publishes it: nfpm
// writes a pre-release as x.y.z~pre, and GitHub turns "~" in asset names
// into "." (the release workflow renames the files the same way first).
// Found in the v0.7.0-rc.1 lab: the command named
// olympos-runner_0.7.0~rc.1-1_<arch>.deb, which the release does not have.
func TestDebVersionIsThePublishedName(t *testing.T) {
	for v, want := range map[string]string{
		"v0.7.0":       "0.7.0",
		"v0.7.0-rc.1":  "0.7.0.rc.1",
		"v0.7.0-rc.12": "0.7.0.rc.12",
		"0.7.0-rc.1":   "0.7.0.rc.1",
		// A dev build has no release: its name is left as it is.
		"dev": "dev",
	} {
		if got := debVersion(v); got != want {
			t.Errorf("debVersion(%q) = %q, want %q", v, got, want)
		}
	}
}
