package queues

import (
	"fmt"
	"math"
	"strconv"
	"strings"
)

// The alerts of Queues (SPEC §21.5, docs/design/queues-nats.md › Alerts):
// each comes from one diagnosis rule, has thresholds with defaults, an
// event and a resolved event (SPEC §14). Operators change the thresholds,
// turn an alert off and pick its channels in Settings › Queues, and
// override them per cluster on the cluster's Alerts tab.

// Alert names (queue_alerts.alert, queue_alert_rules.alert). The event of
// an alert is "queue." + its name, its resolved event "queue." + its name
// + "_resolved".
const (
	AlertConsumerLag      = "consumer_lag"
	AlertConsumerStuck    = "consumer_stuck"
	AlertStreamLimit      = "stream_limit"
	AlertSlowConsumer     = "slow_consumer"
	AlertServerDown       = "server_down"
	AlertRouteDown        = "route_down"
	AlertReplicaBehind    = "replica_behind"
	AlertStorageHigh      = "storage_high"
	AlertCollectionFailed = "collection_failed"
)

// Threshold names (the keys of queue_alert_rules.params).
const (
	ParamMinutes  = "minutes"
	ParamPending  = "pending"
	ParamPercent  = "percent"
	ParamAttempts = "attempts"
)

// ParamSpec is one threshold of an alert.
type ParamSpec struct {
	Key     string  `json:"key"`
	Label   string  `json:"label"`
	Unit    string  `json:"unit"`
	Min     float64 `json:"min"`
	Max     float64 `json:"max"`
	Default float64 `json:"default"`
}

// AlertDef is one alert.
type AlertDef struct {
	Name  string `json:"alert"`
	Label string `json:"label"`
	// When is the condition, with {key} where a threshold goes.
	When   string      `json:"when"`
	Params []ParamSpec `json:"params"`
	// Rule is the diagnosis whose active findings raise it.
	Rule string `json:"rule"`
}

// Event is the alert's event type, ResolvedEvent its resolution's.
func (d AlertDef) Event() string         { return "queue." + d.Name }
func (d AlertDef) ResolvedEvent() string { return "queue." + d.Name + "_resolved" }

// AlertDefs, in display order (the order of Settings › Queues).
var AlertDefs = []AlertDef{
	{Name: AlertConsumerLag, Label: "Consumer lag growing", Rule: RuleConsumerLag,
		When: "Pending grows for {minutes} min and is above {pending}",
		Params: []ParamSpec{
			{Key: ParamMinutes, Label: "Grows for", Unit: "min", Min: 5, Max: 120, Default: 15},
			{Key: ParamPending, Label: "Pending above", Unit: "messages", Min: 1, Max: 1e12, Default: 1000},
		}},
	{Name: AlertConsumerStuck, Label: "Consumer stuck on acks", Rule: RuleConsumerStuck,
		When:   "Ack pending at max for {minutes} min, and no ack for as long",
		Params: []ParamSpec{{Key: ParamMinutes, Label: "At max for", Unit: "min", Min: 1, Max: 120, Default: 5}}},
	{Name: AlertStreamLimit, Label: "Stream near a limit", Rule: RuleStreamLimit,
		When:   "Messages, bytes or age at {percent} % of the stream's max",
		Params: []ParamSpec{{Key: ParamPercent, Label: "At", Unit: "%", Min: 50, Max: 100, Default: NearLimitPct}}},
	{Name: AlertSlowConsumer, Label: "Slow consumer", Rule: RuleSlowConsumer,
		When:   "Any slow consumer event; resolves after {minutes} min without one",
		Params: []ParamSpec{{Key: ParamMinutes, Label: "Resolves after", Unit: "min", Min: 5, Max: 240, Default: 15}}},
	{Name: AlertServerDown, Label: "Server down", Rule: RuleServerDown,
		When:   "Fewer servers than expected for {minutes} min",
		Params: []ParamSpec{{Key: ParamMinutes, Label: "For", Unit: "min", Min: 1, Max: 60, Default: 2}}},
	{Name: AlertRouteDown, Label: "Route down", Rule: RuleRouteDown,
		When:   "A server without a route to another for {minutes} min",
		Params: []ParamSpec{{Key: ParamMinutes, Label: "For", Unit: "min", Min: 1, Max: 60, Default: 2}}},
	{Name: AlertReplicaBehind, Label: "Replica behind", Rule: RuleReplicaBehind,
		When:   "A stream or meta replica not current for {minutes} min",
		Params: []ParamSpec{{Key: ParamMinutes, Label: "For", Unit: "min", Min: 1, Max: 120, Default: 5}}},
	{Name: AlertStorageHigh, Label: "JetStream storage high", Rule: RuleStorageHigh,
		When:   "A server's JetStream store at {percent} % of its max",
		Params: []ParamSpec{{Key: ParamPercent, Label: "At", Unit: "%", Min: 50, Max: 100, Default: 85}}},
	{Name: AlertCollectionFailed, Label: "Collection failed", Rule: RuleCollectionFailed,
		When:   "No server answered {attempts} collections in a row (not while the agent is offline)",
		Params: []ParamSpec{{Key: ParamAttempts, Label: "Collections in a row", Unit: "", Min: 2, Max: 100, Default: 3}}},
}

// alertDef returns the alert named name.
func alertDef(name string) (AlertDef, bool) {
	for _, d := range AlertDefs {
		if d.Name == name {
			return d, true
		}
	}
	return AlertDef{}, false
}

// AlertOfRule is the alert a rule's findings raise ("" for none).
func AlertOfRule(rule string) string {
	for _, d := range AlertDefs {
		if d.Rule == rule {
			return d.Name
		}
	}
	return ""
}

// Params are an alert's thresholds by name.
type Params map[string]float64

// Rule is an alert's effective setting.
type Rule struct {
	Enabled bool
	Params  Params
}

// DefaultRules are the built-in settings: every alert on, at its default
// thresholds.
func DefaultRules() map[string]Rule {
	out := map[string]Rule{}
	for _, d := range AlertDefs {
		p := Params{}
		for _, s := range d.Params {
			p[s.Key] = s.Default
		}
		out[d.Name] = Rule{Enabled: true, Params: p}
	}
	return out
}

// get is the threshold key of alert, from rules or its default.
func get(rules map[string]Rule, alert, key string) float64 {
	if r, ok := rules[alert]; ok {
		if v, ok := r.Params[key]; ok {
			return v
		}
	}
	d, _ := alertDef(alert)
	for _, s := range d.Params {
		if s.Key == key {
			return s.Default
		}
	}
	return 0
}

// CheckParams checks thresholds for alert: every key known, within its
// bounds, whole numbers but for percent. Missing keys take their default.
// It returns the complete thresholds and the field errors.
func CheckParams(alert string, in Params) (Params, map[string]string) {
	d, ok := alertDef(alert)
	errs := map[string]string{}
	if !ok {
		errs["alert"] = "unknown alert"
		return nil, errs
	}
	out := Params{}
	known := map[string]bool{}
	for _, s := range d.Params {
		known[s.Key] = true
		v, ok := in[s.Key]
		if !ok {
			out[s.Key] = s.Default
			continue
		}
		switch {
		case math.IsNaN(v) || math.IsInf(v, 0) || v < s.Min || v > s.Max:
			errs["params."+s.Key] = fmt.Sprintf("From %s to %s.", num(s.Min), num(s.Max))
		case s.Key != ParamPercent && v != math.Trunc(v):
			errs["params."+s.Key] = "A whole number."
		default:
			out[s.Key] = v
		}
	}
	for k := range in {
		if !known[k] {
			errs["params."+k] = "Not a threshold of this alert."
		}
	}
	return out, errs
}

func num(v float64) string { return strconv.FormatFloat(v, 'f', -1, 64) }

// WhenText is the alert's condition with its thresholds filled in.
func WhenText(d AlertDef, p Params) string {
	s := d.When
	for _, x := range d.Params {
		v, ok := p[x.Key]
		if !ok {
			v = x.Default
		}
		t := num(v)
		if x.Key == ParamPending {
			t = thousands(int64(v))
		}
		s = strings.ReplaceAll(s, "{"+x.Key+"}", t)
	}
	return s
}
