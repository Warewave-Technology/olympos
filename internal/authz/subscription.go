package authz

import "strings"

// SubscriptionLabelKey is the label that names a cloud subscription. Keys
// under olympos.io/ are reserved on clusters, so no cluster carries it.
const SubscriptionLabelKey = "olympos.io/subscription"

// SubscriptionLabels are the labels a grant's scope is matched against
// for a cloud subscription (SPEC §22.8): its ID, and env from its tags
// (the tag name without case, as Azure treats tag names) when it is set.
// A scope of other cluster labels covers no subscription.
func SubscriptionLabels(subscriptionID string, tags map[string]string) map[string]string {
	l := map[string]string{SubscriptionLabelKey: strings.ToLower(subscriptionID)}
	if v, ok := EnvTag(tags); ok {
		l["env"] = v
	}
	return l
}

// EnvTag is the value of the env tag, matched without case; ok false when
// there is none (or it is empty).
func EnvTag(tags map[string]string) (string, bool) {
	if v, ok := tags["env"]; ok && strings.TrimSpace(v) != "" {
		return v, true
	}
	for k, v := range tags {
		if strings.EqualFold(k, "env") && strings.TrimSpace(v) != "" {
			return v, true
		}
	}
	return "", false
}
