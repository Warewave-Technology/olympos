package authz

import (
	"sort"
	"strings"

	"github.com/Warewave-Technology/olympos/internal/environment"
)

// SubscriptionLabelKey is the label that names a cloud subscription. Keys
// under olympos.io/ are reserved on clusters, so no cluster carries it.
const SubscriptionLabelKey = "olympos.io/subscription"

// SubscriptionLabels are the labels a grant's scope is matched against
// for a cloud subscription (SPEC §22.8): its ID, and env from its tags
// (the tag name without case, as Azure treats tag names) when it is set.
// The env label is the tag's value written one way (environment.Value:
// trimmed, lower-cased, "production" as "prod", "stg" as "staging"), so
// the scope, the badge and the production flag, which are all derived
// from these labels, agree: a subscription tagged "Env: Production" is
// covered by env=prod and not by env!=prod. A scope of other cluster
// labels covers no subscription.
func SubscriptionLabels(subscriptionID string, tags map[string]string) map[string]string {
	l := map[string]string{SubscriptionLabelKey: strings.ToLower(subscriptionID)}
	if v, ok := EnvTag(tags); ok {
		l[environment.LabelKey] = v
	}
	return l
}

// EnvTag is the value of the env tag, matched without case and written as
// environment.Value writes it; ok false when there is none (or it is
// blank). Azure keeps one tag per name without case; should a map hold
// several, "env" wins, then the first name in byte order.
func EnvTag(tags map[string]string) (string, bool) {
	if v := environment.Value(tags[environment.LabelKey]); v != "" {
		return v, true
	}
	keys := make([]string, 0, len(tags))
	for k := range tags {
		if strings.EqualFold(k, environment.LabelKey) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		if v := environment.Value(tags[k]); v != "" {
			return v, true
		}
	}
	return "", false
}
