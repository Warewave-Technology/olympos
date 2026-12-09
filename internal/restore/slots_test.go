package restore_test

import (
	"context"
	"testing"
	"time"

	"github.com/Warewave-Technology/olympos/internal/restore"
)

func TestTryAcquireTestKeepsOneFree(t *testing.T) {
	s := restore.NewSlots(2)
	relReq, err := s.AcquireRequest(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := s.TryAcquireTest(); ok {
		t.Fatal("a test took the last free slot")
	}
	relReq()
	rel, ok := s.TryAcquireTest()
	if !ok {
		t.Fatal("a test was refused with every slot free")
	}
	if _, ok := s.TryAcquireTest(); ok {
		t.Fatal("a second test took the last free slot")
	}
	if s.Free() != 1 {
		t.Fatalf("free = %d", s.Free())
	}
	rel()
	rel() // idempotent
	if s.Free() != 2 {
		t.Fatalf("free after release = %d", s.Free())
	}
}

// TestRequestTakesSlotBeforeTest: a test holds a slot, a request still gets
// the other, and no second test starts.
func TestRequestTakesSlotBeforeTest(t *testing.T) {
	s := restore.NewSlots(2)
	relTest, ok := s.TryAcquireTest()
	if !ok {
		t.Fatal("test refused")
	}
	defer relTest()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	relReq, err := s.AcquireRequest(ctx)
	if err != nil {
		t.Fatalf("request while a test runs: %v", err)
	}
	defer relReq()
	if _, ok := s.TryAcquireTest(); ok {
		t.Fatal("a second test started")
	}
}

func TestAcquireRequestWaitsAndHonoursContext(t *testing.T) {
	s := restore.NewSlots(1)
	rel, err := s.AcquireRequest(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := s.AcquireRequest(ctx); err == nil {
		t.Fatal("acquired a full limiter")
	}
	got := make(chan error, 1)
	go func() {
		r, err := s.AcquireRequest(context.Background())
		if err == nil {
			r()
		}
		got <- err
	}()
	time.Sleep(50 * time.Millisecond)
	rel()
	select {
	case err := <-got:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a waiting request was not woken")
	}
}
