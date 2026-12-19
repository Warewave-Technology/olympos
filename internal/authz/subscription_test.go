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
