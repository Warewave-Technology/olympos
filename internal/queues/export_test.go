package queues

import "time"

// SetSlotTimes sets SnapshotReadWait and SnapshotWriteTimeout for a test,
// and returns what puts them back.
func SetSlotTimes(wait, write time.Duration) (restore func()) {
	w, wr := readWait, writeTimeout
	readWait, writeTimeout = wait, write
	return func() { readWait, writeTimeout = w, wr }
}
