package authz

import "testing"

func TestSubscriptionScopes(t *testing.T) {
	const sub = "8f21a3d4-0000-4c1e-9a02-00000000c04a"
	prod := SubscriptionLabels(sub, map[string]string{"Env": "prod", "team": "payments"})
	untagged := SubscriptionLabels("71E00000-1111-4222-8333-000000004A2D", nil)
	if prod["env"] != "prod" || prod[SubscriptionLabelKey] != sub || len(prod) != 2 {
		t.Fatalf("%v", prod)
	}
	if _, ok := untagged["env"]; ok || untagged[SubscriptionLabelKey] != "71e00000-1111-4222-8333-000000004a2d" {
		t.Fatalf("%v", untagged)
	}
	for _, c := range []struct {
		scope    string
		labels   map[string]string
		matches  bool
		describe string
	}{
		{"all", prod, true, "all covers every subscription"},
		{"env=prod", prod, true, "an env grant covers prod subscriptions (owner decision 3)"},
		{"env=prod", untagged, false, "an untagged subscription has no env label"},
		{"olympos.io/subscription=" + sub, prod, true, "a subscription grant"},
		{"olympos.io/subscription=" + sub, untagged, false, "another subscription"},
		{"team=payments", prod, false, "other tags are not labels: a cluster-label grant covers no subscription"},
		{"olympos.io/cluster=prod-weu", prod, false, "a cluster grant covers no subscription"},
	} {
		s, err := ParseScope(c.scope)
		if err != nil {
			t.Fatal(err)
		}
		if got := s.Matches(c.labels); got != c.matches {
			t.Errorf("%s: %s on %v = %v", c.describe, c.scope, c.labels, got)
		}
	}
}

// The env label is the tag's value written one way (environment.Value):
// trimmed, lower-cased, prod for production. A production subscription
// tagged in another case or spelling is covered by env=prod and not by
// env!=prod, as its badge says Production.
func TestSubscriptionEnvLabel(t *testing.T) {
	const sub = "8f21a3d4-0000-4c1e-9a02-00000000c04a"
	for _, c := range []struct {
		tags map[string]string
		env  string // "" = no env label
	}{
		{map[string]string{"env": "prod"}, "prod"},
		{map[string]string{"Env": "Prod"}, "prod"},
		{map[string]string{"env": " prod "}, "prod"},
		{map[string]string{"ENV": "PROD"}, "prod"},
		{map[string]string{"env": "Production"}, "prod"},
		{map[string]string{"Env": "PRODUCTION"}, "prod"},
		{map[string]string{"env": "Stg"}, "staging"},
		{map[string]string{"env": "Dev"}, "dev"},
		{map[string]string{"env": "  "}, ""},
		{map[string]string{"team": "payments"}, ""},
		{nil, ""},
	} {
		l := SubscriptionLabels(sub, c.tags)
		if got, ok := l["env"]; got != c.env || ok != (c.env != "") {
			t.Errorf("%v: env label %q (set %v), want %q", c.tags, got, ok, c.env)
		}
	}

	subject := func(role Role, scope string) *Subject {
		sc, err := ParseScope(scope)
		if err != nil {
			t.Fatal(err)
		}
		return &Subject{ActiveIssuer: IssuerLocal, Principal: Principal{Issuer: IssuerLocal, AccountEnabled: true},
			Grants: []Grant{{Role: role, Scope: sc}}}
	}
	prodViewer, devOperator := subject(RoleViewer, "env=prod"), subject(RoleOperator, "env!=prod")
	for _, tags := range []map[string]string{
		{"Env": "Prod"}, {"env": " prod "}, {"ENV": "PROD"}, {"env": "Production"},
	} {
		l := SubscriptionLabels(sub, tags)
		if !prodViewer.Can(PermRead, l) {
			t.Errorf("%v: a viewer scoped env=prod cannot read it", tags)
		}
		if devOperator.Can(PermRead, l) || devOperator.Can(PermOperate, l) {
			t.Errorf("%v: an operator scoped env!=prod can read or operate it", tags)
		}
	}
	// No tag: no env label, as an unlabelled cluster (SPEC §22.8).
	untagged := SubscriptionLabels(sub, nil)
	if prodViewer.Can(PermRead, untagged) || !devOperator.Can(PermRead, untagged) {
		t.Error("an untagged subscription")
	}
}

// Accepting a cloud finding needs security-admin (or admin) on the
// subscription (owner decision 2 of Clouds); operator and viewer cannot,
// and a guest cannot whatever its role.
func TestCloudFindingAccept(t *testing.T) {
	sub := "8f21a3d4-0000-4c1e-9a02-00000000c04a"
	prod := SubscriptionLabels(sub, map[string]string{"env": "prod"})
	dev := SubscriptionLabels(sub, map[string]string{"env": "dev"})
	subject := func(role Role, scope, userType string) *Subject {
		sc, err := ParseScope(scope)
		if err != nil {
			t.Fatal(err)
		}
		return &Subject{ActiveIssuer: IssuerLocal, Principal: Principal{Issuer: IssuerLocal, AccountEnabled: true, UserType: userType},
			Grants: []Grant{{Role: role, Scope: sc}}}
	}
	for _, c := range []struct {
		role   Role
		scope  string
		guest  bool
		labels map[string]string
		can    bool
	}{
		{RoleSecurityAdmin, "env=prod", false, prod, true},
		{RoleSecurityAdmin, "env=prod", false, dev, false},
		{RoleSecurityAdmin, "olympos.io/subscription=" + sub, false, dev, true},
		{RoleAdmin, "all", false, dev, true},
		{RoleOperator, "all", false, prod, false},
		{RoleViewer, "all", false, prod, false},
		{RoleReportAdmin, "all", false, prod, false},
		{RoleAdmin, "all", true, prod, false},
	} {
		ut := ""
		if c.guest {
			ut = "Guest"
		}
		if got := subject(c.role, c.scope, ut).Can(PermCloudFindingAccept, c.labels); got != c.can {
			t.Errorf("%s %s guest=%v on %v: %v", c.role, c.scope, c.guest, c.labels, got)
		}
	}
}
