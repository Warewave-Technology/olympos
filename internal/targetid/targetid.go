// Package targetid computes stable discovery target IDs (SPEC §5).
package targetid

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
)

// Compute returns hex(sha256(cluster_uuid|namespace|service|port)[:16]).
func Compute(clusterID, namespace, service string, port int32) string {
	h := sha256.Sum256([]byte(clusterID + "|" + namespace + "|" + service + "|" + strconv.Itoa(int(port))))
	return hex.EncodeToString(h[:16])
}

// QueueID returns hex(sha256(cluster_uuid|namespace|kind|name)[:16]), the id
// of a NATS workload (SPEC §21.2). It does not include the monitor port, so
// a changed port keeps the workload's history.
func QueueID(clusterID, namespace, kind, name string) string {
	h := sha256.Sum256([]byte("queue|" + clusterID + "|" + namespace + "|" + kind + "|" + name))
	return hex.EncodeToString(h[:16])
}
