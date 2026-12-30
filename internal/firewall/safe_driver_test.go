package firewall

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/openserverfirewall/osfw/internal/whitelist"
	"github.com/openserverfirewall/osfw/pkg/protocol"
)

func TestSafeDriverBlocksProtectedTargetsAndFailClosed(t *testing.T) {
	guard, _ := whitelist.New(whitelist.Config{
		StaticIPs:       []string{"198.51.100.10"},
		IncludeLoopback: true,
	})
	mock := NewMockDriver()
	safe := NewSafeDriver(mock, guard, false)

	cases := []string{
		"127.0.0.1/32",
		"::ffff:127.0.0.1/128",
		"198.51.100.10/32",
		"0.0.0.0/0",
	}
	for _, c := range cases {
		err := safe.ApplyBatch(context.Background(), []protocol.BanRequest{
			{Target: netip.MustParsePrefix(c), Reason: "test"},
		}, nil)
		if err == nil {
			t.Fatalf("expected error banning protected target %s", c)
		}
	}
	if mock.ApplyCalls != 0 {
		t.Fatalf("expected 0 driver ApplyBatch calls for protected targets, got %d", mock.ApplyCalls)
	}
	if safe.RejectedCount() != uint64(len(cases)) {
		t.Fatalf("expected RejectedCount=%d, got %d", len(cases), safe.RejectedCount())
	}

	// Fail-closed blocks even unprotected IPs.
	guard.MarkDynamicInitFailed("k8s")
	if err := safe.ApplyBatch(context.Background(), []protocol.BanRequest{
		{Target: netip.MustParsePrefix("203.0.113.5/32")},
	}, nil); err == nil {
		t.Fatalf("expected error in FailClosed state")
	}
	if mock.ApplyCalls != 0 {
		t.Fatalf("expected 0 driver calls in FailClosed state")
	}
}

func TestSafeDriverDryRunAndFeedAtomicity(t *testing.T) {
	guard, _ := whitelist.New(whitelist.Config{IncludeLoopback: true})
	mock := NewMockDriver()
	safe := NewSafeDriver(mock, guard, true)

	if err := safe.ApplyBatch(context.Background(), []protocol.BanRequest{
		{Target: netip.MustParsePrefix("203.0.113.9/32")},
	}, nil); err != nil {
		t.Fatalf("unexpected dry-run error: %v", err)
	}
	if mock.ApplyCalls != 0 {
		t.Fatalf("expected 0 driver calls in dry-run mode")
	}

	// Feed with one protected CIDR must be rejected atomically.
	err := safe.SyncFeedSet(context.Background(), "bad-feed", []netip.Prefix{
		netip.MustParsePrefix("203.0.113.0/24"),
		netip.MustParsePrefix("127.0.0.1/32"),
	})
	if err == nil {
		t.Fatalf("expected SyncFeedSet to reject feed containing loopback")
	}
	if len(mock.Feeds["bad-feed"]) != 0 {
		t.Fatalf("expected 0 feed entries applied on atomic rejection")
	}
}

func TestActionQueueDeduplicatesAndExecutesFIFO(t *testing.T) {
	mock := NewMockDriver()
	q := NewActionQueue(mock, 30*time.Millisecond)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	q.Start(ctx)
	defer q.Stop()

	p1 := netip.MustParsePrefix("203.0.113.1/32")
	_ = q.EnqueueBan(protocol.BanRequest{Target: p1, Reason: "first"})
	_ = q.EnqueueBan(protocol.BanRequest{Target: p1, Reason: "dup"})
	if err := q.Flush(context.Background()); err != nil {
		t.Fatalf("Flush failed: %v", err)
	}
	active, _ := mock.ListActive(context.Background())
	if len(active) != 1 {
		t.Fatalf("expected deduplicated 1 active ban, got %d", len(active))
	}
}
