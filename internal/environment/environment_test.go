package environment

import "testing"

func TestClassify(t *testing.T) {
	production := Environment{Label: "Production", Tone: "production", TreatedAsProduction: true}
	tests := []struct {
		name   string
		labels map[string]string
		want   Environment
	}{
		{"prod", map[string]string{"env": "prod"}, production},
		{"PRODUCTION", map[string]string{"env": "PRODUCTION"}, production},
		{"stg", map[string]string{"env": "stg"}, Environment{Label: "Staging", Tone: "staging", TreatedAsProduction: false}},
		{"dev", map[string]string{"env": "dev"}, Environment{Label: "Dev", Tone: "other", TreatedAsProduction: false}},
		{"shared", map[string]string{"env": "shared"}, Environment{Label: "Shared", Tone: "other", TreatedAsProduction: false}},
		{"empty map", map[string]string{}, Environment{Label: "No env", Tone: "production", TreatedAsProduction: true}},
		{"empty value", map[string]string{"env": ""}, Environment{Label: "No env", Tone: "production", TreatedAsProduction: true}},
		{"nil map", nil, Environment{Label: "No env", Tone: "production", TreatedAsProduction: true}},
		{"trimmed prod", map[string]string{"env": " prod "}, production},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := Classify(tc.labels); got != tc.want {
				t.Fatalf("Classify(%v) = %+v, want %+v", tc.labels, got, tc.want)
			}
		})
	}
}

func TestLabelKey(t *testing.T) {
	if LabelKey != "env" {
		t.Fatalf("LabelKey = %q, want %q", LabelKey, "env")
	}
}

// Value writes an env value one way: trimmed, lower-cased, and the
// synonyms Classify treats alike written as one, so a label made from it
// agrees with the badge.
func TestValue(t *testing.T) {
	for in, want := range map[string]string{
		"prod":         "prod",
		"Prod":         "prod",
		" prod ":       "prod",
		"PROD":         "prod",
		"production":   "prod",
		"PRODUCTION":   "prod",
		" Production ": "prod",
		"staging":      "staging",
		"Stg":          "staging",
		"Dev":          "dev",
		" QA ":         "qa",
		"":             "",
		"   ":          "",
	} {
		if got := Value(in); got != want {
			t.Errorf("Value(%q) = %q, want %q", in, got, want)
		}
	}
	// Classify reads a value as Value writes it.
	for _, v := range []string{"Prod", " production ", "STG", "Dev", ""} {
		raw, canon := Classify(map[string]string{LabelKey: v}), Classify(map[string]string{LabelKey: Value(v)})
		if raw.Tone != canon.Tone || raw.TreatedAsProduction != canon.TreatedAsProduction {
			t.Errorf("%q: %+v, as %q: %+v", v, raw, Value(v), canon)
		}
	}
}
