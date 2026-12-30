package linuxfw

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/openserverfirewall/osfw/pkg/protocol"
)

func TestIptablesLegacyDriverNeverFlushesAndUsesSwap(t *testing.T) {
	var cmds []string
	runner := func(_ context.Context, bin string, args ...string) (string, error) {
		line := bin + " " + strings.Join(args, " ")
		cmds = append(cmds, line)
		// Simulate chain not yet present so driver creates it.
		if len(args) >= 2 && args[0] == "-nL" {
			return "", errNotFound
		}
		return "OK", nil
	}

	drv := NewIptablesDriver("iptables", "ip6tables", "ipset", runner)
	if err := drv.EnsureReady(context.Background()); err != nil {
		t.Fatalf("EnsureReady failed: %v", err)
	}
	if err := drv.ApplyBatch(context.Background(), []protocol.BanRequest{
		{Target: netip.MustParsePrefix("203.0.113.5/32"), Direction: protocol.DirectionBoth, Duration: time.Hour},
		{Target: netip.MustParsePrefix("2001:db8::9/128"), Direction: protocol.DirectionInbound, Duration: 0},
	}, []netip.Prefix{netip.MustParsePrefix("203.0.113.6/32")}); err != nil {
		t.Fatalf("ApplyBatch failed: %v", err)
	}
	if err := drv.SyncFeedSet(context.Background(), "abuse", []netip.Prefix{
		netip.MustParsePrefix("192.0.2.0/24"),
	}); err != nil {
		t.Fatalf("SyncFeedSet failed: %v", err)
	}

	joined := strings.Join(cmds, "\n")
	if strings.Contains(joined, "iptables -F") || strings.Contains(joined, "ip6tables -F") {
		t.Fatalf("CRITICAL: legacy driver must NEVER emit -F flush:\n%s", joined)
	}
	if !strings.Contains(joined, "NLKFW_BAN_IN") || !strings.Contains(joined, "NLKFW_BAN_OUT") || !strings.Contains(joined, "--match-set nlkfw_both_v4 src -j DROP") || !strings.Contains(joined, "timeout 3600") {
		t.Fatalf("expected NLKFW_BAN_IN/OUT with --match-set DROP and timeout:\n%s", joined)
	}
	if !strings.Contains(joined, "maxelem") || !strings.Contains(joined, "swap") {
		t.Fatalf("expected maxelem and atomic swap:\n%s", joined)
	}
}
