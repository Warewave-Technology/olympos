package restore

import (
	"context"
	"sync"
)

// Slots is the one per-server restore limit that restore requests and
// restore tests share. A request takes any free slot and waits for one; a
// test takes a slot only while at least two are free, so a test never holds
// the last slot and a request that arrives while tests run starts at once.
type Slots struct {
	mu   sync.Mutex
	cond *sync.Cond
	cap  int
	used int
}

// NewSlots returns a limiter of capacity slots (at least 1).
func NewSlots(capacity int) *Slots {
	if capacity < 1 {
		capacity = 1
	}
	s := &Slots{cap: capacity}
	s.cond = sync.NewCond(&s.mu)
	return s
}

// release returns a function that gives one slot back, once.
func (s *Slots) release() func() {
	var once sync.Once
	return func() {
		once.Do(func() {
			s.mu.Lock()
			s.used--
			s.mu.Unlock()
			s.cond.Broadcast()
		})
	}
}

// AcquireRequest waits for any free slot, or for ctx to end (its error).
func (s *Slots) AcquireRequest(ctx context.Context) (release func(), err error) {
	// Wake the waiter when ctx ends: a Cond cannot select.
	stop := context.AfterFunc(ctx, func() {
		s.mu.Lock()
		s.mu.Unlock() //nolint:staticcheck // the lock orders the broadcast after the waiter's check
		s.cond.Broadcast()
	})
	defer stop()
	s.mu.Lock()
	defer s.mu.Unlock()
	for s.used >= s.cap {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		s.cond.Wait()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.used++
	return s.release(), nil
}

// TryAcquireTest takes a slot for a restore test only while at least two
// are free; it never waits.
func (s *Slots) TryAcquireTest() (release func(), ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cap-s.used < 2 {
		return nil, false
	}
	s.used++
	return s.release(), true
}

// MaxTests is how many tests can hold a slot at once: all slots but the
// one a test leaves free, and at least 1.
func (s *Slots) MaxTests() int { return max(s.cap-1, 1) }

// Free is the number of free slots.
func (s *Slots) Free() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cap - s.used
}
