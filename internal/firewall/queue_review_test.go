package firewall

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/openserverfirewall/osfw/pkg/protocol"
)

type flakyDriver struct {
	*MockDriver
	failNext bool
}

func (f *flakyDriver) ApplyBatch(ctx context.Context, add []protocol.BanRequest, rem []netip.Prefix) error {
	if f.failNext {
		f.failNext = false
		return errors.New("transient lock")
	}
	return f.MockDriver.ApplyBatch(ctx, add, rem)
}

func TestActionQueueRetainsFailedBatchAndAllowsRestart(t *testing.T) {
	mock := NewMockDriver()
	flaky := &flakyDriver{MockDriver: mock, failNext: true}
	q := NewActionQueue(flaky, 20*time.Millisecond)
	ctx := context.Background()

	q.Start(ctx)
	p := netip.MustParsePrefix("203.0.113.55/32")
	if err := q.EnqueueBan(protocol.BanRequest{Target: p, Reason: "lock-test"}); err != nil {
		t.Fatal(err)
	}
	// First flush fails -> entry must be retained!
	if err := q.Flush(ctx); err == nil {
		t.Fatalf("expected error from flaky driver")
	}
	// Second flush succeeds -> entry must now be applied!
	if err := q.Flush(ctx); err != nil {
		t.Fatalf("expected retry flush to succeed, got %v", err)
	}
	active, _ := mock.ListActive(ctx)
	if len(active) != 1 || active[0].Target != p {
		t.Fatalf("expected retained ban to be applied on retry, got %+v", active)
	}
	q.Stop()

	// Restarting after Stop() must not exit immediately or panic on second Stop().
	q.Start(ctx)
	q.Stop()
}
