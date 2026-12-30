package firewall

import (
	"context"
	"net/netip"
	"sync"
	"time"

	"github.com/openserverfirewall/osfw/pkg/protocol"
)

// ActionQueue serializes and deduplicates ban/unban operations onto a single FIFO worker.
type ActionQueue struct {
	driver   Driver
	debounce time.Duration

	flushMu  sync.Mutex
	mu       sync.Mutex
	banOrder []netip.Prefix
	bans     map[netip.Prefix]protocol.BanRequest
	unbOrder []netip.Prefix
	unbans   map[netip.Prefix]struct{}
	wakeCh   chan struct{}
	stopCh   chan struct{}
	doneCh   chan struct{}
	started  bool
}

// NewActionQueue creates a queue targeting driver with the given debounce window.
func NewActionQueue(driver Driver, debounce time.Duration) *ActionQueue {
	if debounce <= 0 {
		debounce = 50 * time.Millisecond
	}
	return &ActionQueue{
		driver:   driver,
		debounce: debounce,
		bans:     make(map[netip.Prefix]protocol.BanRequest),
		unbans:   make(map[netip.Prefix]struct{}),
		wakeCh:   make(chan struct{}, 1),
	}
}

func (q *ActionQueue) Start(ctx context.Context) {
	q.mu.Lock()
	if q.started {
		q.mu.Unlock()
		return
	}
	q.stopCh = make(chan struct{})
	q.doneCh = make(chan struct{})
	stopCh := q.stopCh
	doneCh := q.doneCh
	q.started = true
	q.mu.Unlock()

	go func() {
		defer close(doneCh)
		timer := time.NewTimer(q.debounce)
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		armed := false
		for {
			select {
			case <-ctx.Done():
				_ = q.Flush(context.Background())
				return
			case <-stopCh:
				_ = q.Flush(context.Background())
				return
			case <-q.wakeCh:
				if !armed {
					timer.Reset(q.debounce)
					armed = true
				}
			case <-timer.C:
				armed = false
				_ = q.Flush(ctx)
			}
		}
	}()
}

func (q *ActionQueue) Stop() {
	q.mu.Lock()
	if !q.started {
		q.mu.Unlock()
		return
	}
	q.started = false
	stopCh := q.stopCh
	doneCh := q.doneCh
	q.mu.Unlock()
	close(stopCh)
	<-doneCh
}

func (q *ActionQueue) EnqueueBan(req protocol.BanRequest) error {
	n, err := req.Normalize()
	if err != nil {
		return err
	}
	q.mu.Lock()
	delete(q.unbans, n.Target)
	if _, exists := q.bans[n.Target]; !exists {
		q.banOrder = append(q.banOrder, n.Target)
	}
	q.bans[n.Target] = n
	q.mu.Unlock()
	select {
	case q.wakeCh <- struct{}{}:
	default:
	}
	return nil
}

func (q *ActionQueue) EnqueueUnban(prefix netip.Prefix) error {
	cp, err := protocol.CanonicalPrefix(prefix)
	if err != nil {
		return err
	}
	q.mu.Lock()
	delete(q.bans, cp)
	if _, exists := q.unbans[cp]; !exists {
		q.unbOrder = append(q.unbOrder, cp)
	}
	q.unbans[cp] = struct{}{}
	q.mu.Unlock()
	select {
	case q.wakeCh <- struct{}{}:
	default:
	}
	return nil
}

// Flush drains queued actions serially. If ApplyBatch fails, items remain queued for retry.
func (q *ActionQueue) Flush(ctx context.Context) error {
	q.flushMu.Lock()
	defer q.flushMu.Unlock()

	q.mu.Lock()
	if len(q.bans) == 0 && len(q.unbans) == 0 {
		q.mu.Unlock()
		return nil
	}
	add := make([]protocol.BanRequest, 0, len(q.bans))
	for _, p := range q.banOrder {
		if r, ok := q.bans[p]; ok {
			add = append(add, r)
		}
	}
	rem := make([]netip.Prefix, 0, len(q.unbans))
	for _, p := range q.unbOrder {
		if _, ok := q.unbans[p]; ok {
			rem = append(rem, p)
		}
	}
	q.mu.Unlock()

	if err := q.driver.ApplyBatch(ctx, add, rem); err != nil {
		return err
	}

	q.mu.Lock()
	for _, r := range add {
		if cur, ok := q.bans[r.Target]; ok && cur == r {
			delete(q.bans, r.Target)
		}
	}
	for _, p := range rem {
		delete(q.unbans, p)
	}
	if len(q.bans) == 0 {
		q.banOrder = nil
	}
	if len(q.unbans) == 0 {
		q.unbOrder = nil
	}
	q.mu.Unlock()
	return nil
}
