package linuxfw

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/openserverfirewall/osfw/internal/policy"
	"github.com/openserverfirewall/osfw/pkg/protocol"
)

func TestNftReviewFixes(t *testing.T) {
	p := policy.DefaultPolicy()
	p.Mode = "native"
	p.Ports.Inbound.TCP = []int{22, 80, 443, 80} // duplicate port!
	p.Limits.SynFlood = policy.SynFloodConfig{Enabled: true, Rate: 100, Burst: 30}
	p.Limits.PortFlood = []policy.PortFloodRule{{Port: 443, Proto: "tcp", Max: 40, Window: "5s"}}
	p.Limits.ConnLimit = []policy.ConnLimitRule{{Port: 80, Max: 100}}

	// Overlapping CIDRs (just like rancher_k8s.yaml!)
	wl := []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("10.42.0.0/16"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("172.16.0.0/12"),
	}
	out, err := RenderNftRuleset(p, wl, nil, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	// C1: synflood must NOT short-circuit allowlist with accept!
	if strings.Contains(out, "tcp flags syn limit rate 100/second") {
		t.Fatalf("C1: synflood must not accept before allowlist:\n%s", out)
	}
	if !strings.Contains(out, "tcp flags & (fin|syn|rst|ack) == syn limit rate over 100/second burst 30 packets drop") {
		t.Fatalf("C1: expected pure-SYN drop-over rule:\n%s", out)
	}
	// C2: portflood must NOT emit invalid `40/5s` or deprecated `meter`!
	if strings.Contains(out, "/5s") || strings.Contains(out, " meter ") {
		t.Fatalf("C2: invalid /5s or deprecated meter emitted:\n%s", out)
	}
	if !strings.Contains(out, "pf_v4_0") || !strings.Contains(out, "pf_v6_0") {
		t.Fatalf("C2: expected IPv4 & IPv6 dynamic sets for portflood:\n%s", out)
	}
	// C4: overlapping whitelist CIDRs must be coalesced (10.42.0.0/16 merged into 10.0.0.0/8)
	if strings.Contains(out, "10.42.0.0/16") {
		t.Fatalf("C4: expected overlapping 10.42.0.0/16 merged into 10.0.0.0/8:\n%s", out)
	}
	if strings.Count(out, "80,") > 1 || strings.Contains(out, "80, 80") {
		t.Fatalf("C4: duplicate port 80 emitted:\n%s", out)
	}
	// C8: DHCPv6 inbound + outbound DHCPv4/v6
	if !strings.Contains(out, "udp sport 547 udp dport 546 accept") || !strings.Contains(out, "udp dport { 67, 547 } accept") {
		t.Fatalf("C8: missing DHCPv6 inbound or DHCPv4/v6 outbound:\n%s", out)
	}
	// I1: per-IP connlimit dynamic set
	if strings.Contains(out, "tcp dport 80 ct count over 100 drop") {
		t.Fatalf("I1: global connlimit must be replaced by per-IP dynamic set:\n%s", out)
	}

	// C5: prerouting must emit individual iifname rules, not wildcard anonymous set
	pk := policy.DefaultPolicy()
	pk.Mode = "k8s_safe"
	outK8s, err := RenderNftRuleset(pk, nil, nil, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(outK8s, `iifname { "lo", "cni0"`) {
		t.Fatalf("C5: anonymous wildcard iifname set fails on K8s CNI:\n%s", outK8s)
	}
	if !strings.Contains(outK8s, `iifname "cali*" accept`) {
		t.Fatalf("C5: expected individual iifname wildcard rule:\n%s", outK8s)
	}

	// C3: RenderNftBatchForSet deletes only from the known target set(s)
	batch, err := RenderNftBatchTargeted(
		[]protocol.BanRequest{{Target: netip.MustParsePrefix("203.0.113.5/32"), Direction: protocol.DirectionBoth, Duration: time.Hour}},
		[]BanRemoval{{Prefix: netip.MustParsePrefix("203.0.113.6/32"), Direction: protocol.DirectionInbound}},
	)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(batch, "block_both_v4 { 203.0.113.6 }") {
		t.Fatalf("C3: inbound-only removal must NOT delete from block_both_v4:\n%s", batch)
	}
	if !strings.Contains(batch, "delete element inet nlkfw block_in_v4 { 203.0.113.6 }") {
		t.Fatalf("C3: expected targeted delete on block_in_v4:\n%s", batch)
	}
}
