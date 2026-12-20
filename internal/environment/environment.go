// Package environment classifies a cluster's env label into the environment
// badge shown in the UI and decides whether the cluster counts as production.
package environment

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// LabelKey is the cluster label that holds the environment.
const LabelKey = "env"

// Environment is the badge for a cluster's env label.
type Environment struct {
	Label               string `json:"label"`
	Tone                string `json:"tone"`
	TreatedAsProduction bool   `json:"treated_as_production"`
}

// Value writes an env value one way: trimmed and lower-cased, with the
// synonyms Classify treats alike written as one ("production" as "prod",
// "stg" as "staging"); "" when it is blank. A label made from it (a cloud
// subscription's, from its env tag) matches the grants that its badge
// suggests.
func Value(v string) string {
	switch v = strings.ToLower(strings.TrimSpace(v)); v {
	case "production":
		return "prod"
	case "stg":
		return "staging"
	}
	return v
}

// Classify maps the env label to an Environment. Matching is case-insensitive
// and ignores surrounding spaces (Value). A missing or empty label counts as
// production, so an unlabelled cluster is never treated as safe.
func Classify(labels map[string]string) Environment {
	value := strings.TrimSpace(labels[LabelKey])
	switch Value(value) {
	case "":
		return Environment{Label: "No env", Tone: "production", TreatedAsProduction: true}
	case "prod":
		return Environment{Label: "Production", Tone: "production", TreatedAsProduction: true}
	case "staging":
		return Environment{Label: "Staging", Tone: "staging", TreatedAsProduction: false}
	default:
		r, size := utf8.DecodeRuneInString(value)
		label := string(unicode.ToUpper(r)) + value[size:]
		return Environment{Label: label, Tone: "other", TreatedAsProduction: false}
	}
}
