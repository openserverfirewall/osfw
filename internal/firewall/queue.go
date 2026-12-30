package firewall

import (
	"context"
	"net/netip"
	"sync"
	"time"

	"github.com/nlksoft/nlkfw/pkg/protocol"
)

// ActionQueue serializes and deduplicates ban/unban operations onto a single FIFO worker.
type ActionQueue struct {
	driver   Driver
	debounce time.Duration

	mu      sync.Mutex
	bans    map[netip.Prefix]protocol.BanRequest
	unbans  map[netip.Prefix]struct{}
	wakeCh  chan struct{}
	stopCh  chan struct{}
	doneCh  chan struct{}
	started bool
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
		stopCh:   make(chan struct{}),
		doneCh:   make(chan struct{}),
	}
}

func (q *ActionQueue) Start(ctx context.Context) {
	q.mu.Lock()
	if q.started {
		q.mu.Unlock()
		return
	}
	q.started = true
	q.mu.Unlock()

	go func() {
		defer close(q.doneCh)
		timer := time.NewTimer(q.debounce)
		if !timer.Stop() {
			<-timer.C
		}
		armed := false
		for {
			select {
			case <-ctx.Done():
				_ = q.Flush(context.Background())
				return
			case <-q.stopCh:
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
	q.mu.Unlock()
	close(q.stopCh)
	<-q.doneCh
}

func (q *ActionQueue) EnqueueBan(req protocol.BanRequest) error {
	n, err := req.Normalize()
	if err != nil {
		return err
	}
	q.mu.Lock()
	delete(q.unbans, n.Target)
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
	q.unbans[cp] = struct{}{}
	q.mu.Unlock()
	select {
	case q.wakeCh <- struct{}{}:
	default:
	}
	return nil
}

func (q *ActionQueue) Flush(ctx context.Context) error {
	q.mu.Lock()
	if len(q.bans) == 0 && len(q.unbans) == 0 {
		q.mu.Unlock()
		return nil
	}
	add := make([]protocol.BanRequest, 0, len(q.bans))
	for _, r := range q.bans {
		add = append(add, r)
	}
	rem := make([]netip.Prefix, 0, len(q.unbans))
	for p := range q.unbans {
		rem = append(rem, p)
	}
	clear(q.bans)
	clear(q.unbans)
	q.mu.Unlock()

	return q.driver.ApplyBatch(ctx, add, rem)
}
