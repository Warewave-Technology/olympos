package app

import (
	"testing"

	"github.com/Warewave-Technology/olympos/internal/authz"
	"github.com/Warewave-Technology/olympos/internal/config"
	"github.com/Warewave-Technology/olympos/internal/server"
)

// The reports scheduler checks each run's owner against the grants of
// issuerOf, while the HTTP server authorizes the principals of its own
// Issuer. They must be the same: a dev-mode install without a tenant (the
// lab) once gave the scheduler "entra:" and the dev login's principals
// "entra:<zero tenant>", so every report there was refused as made by an
// owner without the scope (found by TestM13ScheduledReports).
func TestIssuerOfIsTheServers(t *testing.T) {
	cfg := func(mode, tenant string, dev bool) *config.Server {
		c := &config.Server{DevMode: dev}
		c.Auth.Mode = mode
		c.Entra.TenantID = tenant
		return c
	}
	for _, c := range []*config.Server{
		cfg(config.AuthEntra, "", true),
		cfg(config.AuthEntra, "AAAA1111-2222-3333-4444-555566667777", false),
		cfg(config.AuthEntra, "aaaa1111-2222-3333-4444-555566667777", true),
		cfg(config.AuthLocal, "", false),
		cfg(config.AuthLocal, "", true),
	} {
		srv := &server.Server{Mode: c.Auth.Mode, TenantID: entraTenant(c)}
		if got, want := issuerOf(c), srv.Issuer(); got != want {
			t.Errorf("mode %s, tenant %q, dev %v: issuerOf %q, the server's %q", c.Auth.Mode, c.Entra.TenantID, c.DevMode, got, want)
		}
	}
	if got := issuerOf(cfg(config.AuthEntra, "", true)); got != authz.EntraIssuer(devTenantID) {
		t.Errorf("dev mode without a tenant: %q, want the dev login's %q", got, authz.EntraIssuer(devTenantID))
	}
}
