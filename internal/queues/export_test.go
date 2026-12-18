package queues

import "time"

// SetSlotTimes sets SnapshotReadWait and SnapshotWriteTimeout for a test,
// and returns what puts them back.
func SetSlotTimes(wait, write time.Duration) (restore func()) {
	w, wr := readWait.Load(), writeTimeout.Load()
	readWait.Store(int64(wait))
	writeTimeout.Store(int64(write))
	return func() {
		readWait.Store(w)
		writeTimeout.Store(wr)
	}
}
