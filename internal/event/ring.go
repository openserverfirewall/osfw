package event

import (
	"sync"

	"github.com/openserverfirewall/osfw/pkg/protocol"
)

// RingBuffer is a bounded FIFO queue for normalized SecurityEvents.
// When full, new events are dropped cleanly (backpressure) without unbounded heap growth.
type RingBuffer struct {
	mu      sync.Mutex
	buf     []protocol.SecurityEvent
	head    int
	tail    int
	count   int
	dropped uint64
}

// NewRingBuffer allocates a RingBuffer with capacity >= 1.
func NewRingBuffer(capacity int) *RingBuffer {
	if capacity <= 0 {
		capacity = 1024
	}
	return &RingBuffer{buf: make([]protocol.SecurityEvent, capacity)}
}

// Push enqueues ev, returning true if the buffer was full and the event was dropped.
func (r *RingBuffer) Push(ev protocol.SecurityEvent) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.count == len(r.buf) {
		r.dropped++
		return true
	}
	r.buf[r.tail] = ev
	r.tail = (r.tail + 1) % len(r.buf)
	r.count++
	return false
}

// Pop dequeues the oldest event if present.
func (r *RingBuffer) Pop() (protocol.SecurityEvent, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.count == 0 {
		return protocol.SecurityEvent{}, false
	}
	ev := r.buf[r.head]
	r.buf[r.head] = protocol.SecurityEvent{}
	r.head = (r.head + 1) % len(r.buf)
	r.count--
	return ev, true
}

// PopBatch dequeues up to max events in FIFO order.
func (r *RingBuffer) PopBatch(max int) []protocol.SecurityEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.count == 0 || max <= 0 {
		return nil
	}
	n := max
	if n > r.count {
		n = r.count
	}
	out := make([]protocol.SecurityEvent, n)
	for i := 0; i < n; i++ {
		out[i] = r.buf[r.head]
		r.buf[r.head] = protocol.SecurityEvent{}
		r.head = (r.head + 1) % len(r.buf)
	}
	r.count -= n
	return out
}

func (r *RingBuffer) Len() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.count
}

func (r *RingBuffer) Cap() int { return len(r.buf) }

func (r *RingBuffer) Dropped() uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.dropped
}
