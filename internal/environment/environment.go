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

// Classify maps the env label to an Environment. Matching is case-insensitive
// and ignores surrounding spaces. A missing or empty label counts as
// production, so an unlabelled cluster is never treated as safe.
func Classify(labels map[string]string) Environment {
	value := strings.TrimSpace(labels[LabelKey])
	switch strings.ToLower(value) {
	case "":
		return Environment{Label: "No env", Tone: "production", TreatedAsProduction: true}
	case "prod", "production":
		return Environment{Label: "Production", Tone: "production", TreatedAsProduction: true}
	case "staging", "stg":
		return Environment{Label: "Staging", Tone: "staging", TreatedAsProduction: false}
	default:
		r, size := utf8.DecodeRuneInString(value)
		label := string(unicode.ToUpper(r)) + value[size:]
		return Environment{Label: label, Tone: "other", TreatedAsProduction: false}
	}
}
