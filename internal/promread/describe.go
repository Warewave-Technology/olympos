package promread

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/google/uuid"
)

// Doer runs a query (*Reader, or a dashboard's Querier).
type Doer interface {
	Do(ctx context.Context, q Query) (*Answer, error)
}

// Describe reads the version and the retention of a cluster's Prometheus
// in use from Prometheus itself (/api/v1/status/buildinfo and
// runtimeinfo), so that an instance found through the annotation has them
// too, and an operator instance's version is Prometheus's, not its image
// tag (v0.11.0-rc.1 lab test). Either is "" when it cannot be read; the
// reads go through the guard and the 15 s cache as any other.
func Describe(ctx context.Context, q Doer, cluster uuid.UUID, principal string) (version, retention string) {
	read := func(ep Endpoint, into any) bool {
		ans, err := q.Do(ctx, Query{Cluster: cluster, Principal: principal, Endpoint: ep})
		return err == nil && ans.Result != nil && json.Unmarshal(ans.Raw, into) == nil
	}
	var build struct {
		Version string `json:"version"`
	}
	if read(EPBuildInfo, &build) {
		version = text(build.Version, 64)
		if version != "" && version[0] >= '0' && version[0] <= '9' {
			version = "v" + version
		}
	}
	var rt struct {
		StorageRetention string `json:"storageRetention"`
	}
	if read(EPRuntimeInfo, &rt) {
		retention = text(strings.TrimSpace(rt.StorageRetention), 64)
	}
	return version, retention
}
