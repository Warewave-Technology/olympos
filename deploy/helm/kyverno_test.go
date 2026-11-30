package helm

import (
	"bytes"
	"os"
	"slices"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

// deploy/kyverno/falco-signature.yaml (security review v0.5, finding 19):
// every image of every pod in olympos-runtime must be the mirror's, in
// containers, init and ephemeral containers alike, on create and update;
// and the mirror's images must carry the Olympos release signature. Read
// against Kyverno's documented fields, not run in a cluster.
func TestKyvernoFalcoPolicy(t *testing.T) {
	b, err := os.ReadFile("../kyverno/falco-signature.yaml")
	if err != nil {
		t.Fatal(err)
	}
	type rule struct {
		Operations []string `json:"operations"`
		Resources  []string `json:"resources"`
	}
	type policy struct {
		Kind string `json:"kind"`
		Spec struct {
			ValidationActions []string `json:"validationActions"`
			FailurePolicy     string   `json:"failurePolicy"`
			MatchConstraints  struct {
				NamespaceSelector struct {
					MatchLabels map[string]string `json:"matchLabels"`
				} `json:"namespaceSelector"`
				ResourceRules []rule `json:"resourceRules"`
			} `json:"matchConstraints"`
			MatchImageReferences []struct {
				Glob string `json:"glob"`
			} `json:"matchImageReferences"`
			Validations []struct {
				Expression string `json:"expression"`
			} `json:"validations"`
		} `json:"spec"`
	}
	byKind := map[string]policy{}
	for _, doc := range bytes.Split(b, []byte("\n---\n")) {
		var p policy
		if err := yaml.Unmarshal(doc, &p); err != nil {
			t.Fatal(err)
		}
		byKind[p.Kind] = p
	}
	const mirror = "ghcr.io/warewave-technology/falco"
	for _, kind := range []string{"ImageValidatingPolicy", "ValidatingPolicy"} {
		p, ok := byKind[kind]
		if !ok {
			t.Fatalf("no %s", kind)
		}
		s := p.Spec
		if !slices.Equal(s.ValidationActions, []string{"Deny"}) || s.FailurePolicy != "Fail" {
			t.Errorf("%s: actions %v, failurePolicy %q", kind, s.ValidationActions, s.FailurePolicy)
		}
		if s.MatchConstraints.NamespaceSelector.MatchLabels["kubernetes.io/metadata.name"] != "olympos-runtime" {
			t.Errorf("%s: namespace %v", kind, s.MatchConstraints.NamespaceSelector)
		}
		var ops, res []string
		for _, r := range s.MatchConstraints.ResourceRules {
			ops, res = append(ops, r.Operations...), append(res, r.Resources...)
		}
		if !slices.Contains(ops, "CREATE") || !slices.Contains(ops, "UPDATE") {
			t.Errorf("%s: operations %v", kind, ops)
		}
		if kind == "ValidatingPolicy" && (!slices.Contains(res, "pods") || !slices.Contains(res, "pods/ephemeralcontainers")) {
			t.Errorf("%s: resources %v", kind, res)
		}
	}
	vp := byKind["ValidatingPolicy"].Spec.Validations
	if len(vp) != 1 {
		t.Fatalf("ValidatingPolicy validations %v", vp)
	}
	for _, want := range []string{"object.spec.containers", "object.spec.?initContainers", "object.spec.?ephemeralContainers", `"` + mirror + `:"`, `"` + mirror + `@"`} {
		if !strings.Contains(vp[0].Expression, want) {
			t.Errorf("ValidatingPolicy expression lacks %s: %s", want, vp[0].Expression)
		}
	}
	if g := byKind["ImageValidatingPolicy"].Spec.MatchImageReferences; len(g) != 1 || g[0].Glob != mirror+"*" {
		t.Errorf("signature policy images %v", g)
	}
}
