package authz

import "testing"

func TestScopeWithin(t *testing.T) {
	for _, c := range []struct {
		sel, scope string
		want       bool
	}{
		{"env=prod", "all", true},
		{"all", "env=prod", false},
		{"env=prod", "env=prod", true},
		{"env=prod,team=a", "env=prod", true},
		{"team=a", "env=prod", false}, // a cluster relabelled team=a later is outside
		{"env in (prod)", "env=prod", true},
		{"env in (prod,dev)", "env=prod", false},
		{"env=prod", "env in (prod,dev)", true},
		{"env=prod", "env", true},
		{"env", "env=prod", false},
		{"env=prod", "env!=dev", true},
		{"env notin (dev,test)", "env!=dev", true},
		{"env!=dev", "env notin (dev,test)", false},
		{"!env", "env!=dev", true},
		{"!env", "!env", true},
		{"env=prod", "!env", false},
		{"env=prod,region=weu", "env=prod,region in (weu,neu)", true},
		{"env=prod", "env=prod,region=weu", false},
		{"tier>2", "tier>2", true},
		{"tier>3", "tier>2", false},
		{"tier>2", "tier", true},
		{"tier in (3,4)", "tier>2", true},
	} {
		sel, err := ParseScope(c.sel)
		if err != nil {
			t.Fatal(err)
		}
		scope, err := ParseScope(c.scope)
		if err != nil {
			t.Fatal(err)
		}
		if got := sel.Within(scope); got != c.want {
			t.Errorf("%q within %q = %v, want %v", c.sel, c.scope, got, c.want)
		}
	}
}

func TestCanWithin(t *testing.T) {
	prod, _ := ParseScope("env=prod")
	dev, _ := ParseScope("env=dev")
	p := Principal{AccountEnabled: true, Issuer: "local"}
	s := &Subject{Principal: p, ActiveIssuer: "local", Grants: []Grant{{Role: RoleSecurityAdmin, Scope: prod}, {Role: RoleViewer, Scope: dev}}}
	sel := func(v string) Scope { x, _ := ParseScope(v); return x }
	if !s.CanWithin(PermRuntimeExceptions, sel("env=prod,team=a")) {
		t.Error("inside the security-admin grant: refused")
	}
	if s.CanWithin(PermRuntimeExceptions, sel("env=dev")) {
		t.Error("inside a viewer grant only: allowed")
	}
	if s.CanWithin(PermRuntimeExceptions, sel("team=a")) {
		t.Error("a selector wider than the grant: allowed")
	}
	guest := &Subject{Principal: Principal{AccountEnabled: true, Issuer: "local", UserType: "Guest"}, ActiveIssuer: "local", Grants: s.Grants}
	if guest.CanWithin(PermRuntimeExceptions, sel("env=prod")) {
		t.Error("a guest makes exceptions")
	}
}

func TestScopePins(t *testing.T) {
	for sel, want := range map[string]bool{
		"olympos.io/cluster=prod-weu": true, "olympos.io/cluster in (a,b),env=prod": true, "olympos.io/cluster!=a": false,
		"olympos.io/cluster": false, "env=prod": false, "all": false,
	} {
		sc, err := ParseScope(sel)
		if err != nil {
			t.Fatal(err)
		}
		if got := sc.Pins("olympos.io/cluster"); got != want {
			t.Errorf("%q pins = %v", sel, got)
		}
	}
}
