package restore

import (
	"testing"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/backup"
)

// UnregisterInspectorForTest removes engine's inspector until t ends.
func UnregisterInspectorForTest(t *testing.T, engine string) {
	inspectorsMu.Lock()
	old, ok := inspectors[engine]
	delete(inspectors, engine)
	inspectorsMu.Unlock()
	t.Cleanup(func() {
		if ok {
			RegisterInspector(engine, old)
		}
	})
}

// MarkInFlightForTest puts id on x's list of restores in flight, as Execute
// does, until the returned function is called.
func MarkInFlightForTest(x *Executor, id uuid.UUID) func() {
	x.track(id)
	return func() { x.untrack(id) }
}

// SetRestorerForTest makes w restore with what f returns for an engine
// instead of the registered restorer (an end-to-end test wraps the real
// engine to look at the test server before it is removed).
func (w *TestWorker) SetRestorerForTest(f func(engine string) (backup.Restorer, bool)) {
	w.restorerFor = f
}

// SetInspectorForTest makes w check the fresh test server with what f
// returns for an engine instead of the registered inspector (this
// package's tests register fakes).
func (w *TestWorker) SetInspectorForTest(f func(engine string) (TargetInspector, bool)) {
	w.inspectorFor = f
}

// CheckStaleProgressWriteForTest is checkStaleProgressWrite for the
// running request id of x: an older progress write that runs after a
// newer one leaves the newer progress.
func CheckStaleProgressWriteForTest(t *testing.T, x *Executor, id uuid.UUID) {
	checkStaleProgressWrite(t, x.DB, "restore_requests", x.progressConf(), id, false)
}
