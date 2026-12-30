package linuxfw

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/openserverfirewall/osfw/internal/policy"
	"github.com/openserverfirewall/osfw/pkg/protocol"
)

func TestRenderNftRulesetSafetyAndOrdering(t *testing.T) {
	p := policy.DefaultPolicy()
	p.Mode = "native"
	p.Bans.Direction = "both"
	p.Ports.Inbound.TCP = []int{22, 80, 443}
	p.Ports.Inbound.UDP = []int{443}
	p.Ports.Outbound.TCP = []int{53, 80, 443}
	p.Ports.Outbound.UDP = []int{53, 123}
	p.Limits.SynFlood = policy.SynFloodConfig{Enabled: true, Rate: 100, Burst: 30}
	p.Limits.PortFlood = []policy.PortFloodRule{{Port: 443, Proto: "tcp", Max: 40, Window: "5s"}}
	p.Limits.ConnLimit = []policy.ConnLimitRule{{Port: 80, Max: 100}}

	wl := []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("198.51.100.10/32")}
	bans := []protocol.BanRequest{{Target: netip.MustParsePrefix("203.0.113.9/32"), Direction: protocol.DirectionBoth, Duration: time.Hour}}
	feeds := map[string][]netip.Prefix{"abuse": {netip.MustParsePrefix("192.0.2.0/24")}}

	out, err := RenderNftRuleset(p, wl, bans, feeds, false)
	if err != nil {
		t.Fatalf("RenderNftRuleset failed: %v", err)
	}
	if strings.Contains(out, "flush ruleset") {
		t.Fatalf("CRITICAL: ruleset must NEVER emit 'flush ruleset'")
	}
	if !strings.Contains(out, "table inet nlkfw") {
		t.Fatalf("expected dedicated table inet nlkfw")
	}
	idxLo := strings.Index(out, `iifname "lo" accept`)
	idxEst := strings.Index(out, "ct state established,related accept")
	idxWL := strings.Index(out, "@whitelist_v4 accept")
	idxBlock := strings.Index(out, "@block_both_v4 drop")
	idxDrop := strings.Index(out, "policy drop;")
	if idxLo < 0 || idxEst < 0 || idxWL < 0 || idxBlock < 0 || idxDrop < 0 {
		t.Fatalf("missing essential ruleset clauses:\n%s", out)
	}
	if !(idxLo < idxBlock && idxEst < idxBlock && idxWL < idxBlock) {
		t.Fatalf("safety accepts must precede block drops:\n%s", out)
	}
	if !strings.Contains(out, "chain output") || !strings.Contains(out, "ip daddr @block_both_v4 drop") {
		t.Fatalf("expected outbound drop for DirectionBoth:\n%s", out)
	}
	if !strings.Contains(out, "feed_abuse_v4") {
		t.Fatalf("expected metadata-free feed set:\n%s", out)
	}
}

func TestRenderNftModesAndBatch(t *testing.T) {
	p := policy.DefaultPolicy()
	p.Mode = "block_only"
	out, err := RenderNftRuleset(p, nil, nil, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "policy drop;") {
		t.Fatalf("block_only mode must not emit policy drop:\n%s", out)
	}

	pk := policy.DefaultPolicy()
	pk.Mode = "k8s_safe"
	outK8s, err := RenderNftRuleset(pk, nil, nil, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(outK8s, "hook prerouting") || !strings.Contains(outK8s, "cni0") {
		t.Fatalf("expected k8s_safe prerouting hook with CNI exclusions:\n%s", outK8s)
	}

	batch, err := RenderNftBatch(
		[]protocol.BanRequest{{Target: netip.MustParsePrefix("203.0.113.5/32"), Direction: protocol.DirectionBoth, Duration: time.Hour}},
		[]netip.Prefix{netip.MustParsePrefix("203.0.113.6/32")},
	)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(batch, "timeout 3600s") || !strings.Contains(batch, "delete element inet nlkfw") {
		t.Fatalf("unexpected batch output:\n%s", batch)
	}
}
