package notify

import (
	"strings"
	"testing"
)

// cloud.collection_failed is sent for the inventory, the posture and the
// cost read (the v0.10.0-rc.1 lab test got "Cost failed 3 times in a row"),
// and the routing UI says so.
func TestCloudCollectionFailedNamesEveryKind(t *testing.T) {
	d := descriptions[CloudCollectionFailed]
	for _, kind := range []string{"inventory", "posture", "cost"} {
		if !strings.Contains(d, kind) {
			t.Errorf("%q does not name the %s", d, kind)
		}
	}
}
