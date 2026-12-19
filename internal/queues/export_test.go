package queues

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
)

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

// HoldSlot is holdSlot, for the tests of the write deadline.
var HoldSlot = holdSlot

// SnapshotReadsTaken is how many of the server's snapshot read slots are
// taken.
func SnapshotReadsTaken() int { return len(snapshotReads) }

// WaitCollections waits for the collections Tick started.
func (c *Collector) WaitCollections() { c.wg.Wait() }

// SetMonitorTimes sets RequestTimeout, StallTimeout and StallWait for a
// test, and returns what puts them back.
func SetMonitorTimes(request, stall, wait time.Duration) (restore func()) {
	r, s, w := requestTimeoutV.Load(), stallTimeoutV.Load(), stallWaitV.Load()
	requestTimeoutV.Store(int64(request))
	stallTimeoutV.Store(int64(stall))
	stallWaitV.Store(int64(wait))
	return func() {
		requestTimeoutV.Store(r)
		stallTimeoutV.Store(s)
		stallWaitV.Store(w)
	}
}

// CollectOne reads one monitored workload and waits for it.
func (c *Collector) CollectOne(ctx context.Context, id uuid.UUID) error {
	c.init()
	if err := c.ensureParts(ctx, c.now()); err != nil {
		return err
	}
	ts, err := targets(ctx, c.DB)
	if err != nil {
		return err
	}
	for _, t := range ts {
		if t.QueueClusterID == id {
			return c.collectSafe(ctx, t)
		}
	}
	return errors.New("not a monitored workload")
}
