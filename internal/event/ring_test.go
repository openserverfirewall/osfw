package event

import (
	"sync"
	"testing"

	"github.com/openserverfirewall/osfw/pkg/protocol"
)

func TestRingBufferFIFOAndOverflow(t *testing.T) {
	rb := NewRingBuffer(3)
	if dropped := rb.Push(protocol.SecurityEvent{ID: "1"}); dropped {
		t.Fatalf("unexpected drop on event 1")
	}
	rb.Push(protocol.SecurityEvent{ID: "2"})
	rb.Push(protocol.SecurityEvent{ID: "3"})
	if dropped := rb.Push(protocol.SecurityEvent{ID: "4"}); !dropped {
		t.Fatalf("expected overflow drop when pushing 4th event into cap=3 buffer")
	}
	if rb.Dropped() != 1 {
		t.Fatalf("expected Dropped()=1, got %d", rb.Dropped())
	}
	batch := rb.PopBatch(2)
	if len(batch) != 2 || batch[0].ID != "1" || batch[1].ID != "2" {
		t.Fatalf("unexpected FIFO batch: %+v", batch)
	}
	ev, ok := rb.Pop()
	if !ok || ev.ID != "3" {
		t.Fatalf("expected event 3, got (%+v, %v)", ev, ok)
	}
	if _, ok := rb.Pop(); ok {
		t.Fatalf("expected empty buffer")
	}
}

func TestRingBufferConcurrentSafety(t *testing.T) {
	rb := NewRingBuffer(64)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 1000; i++ {
			rb.Push(protocol.SecurityEvent{ID: "x"})
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 1000; i++ {
			rb.Pop()
		}
	}()
	wg.Wait()
}
