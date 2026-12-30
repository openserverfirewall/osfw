package linuxfw

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/openserverfirewall/osfw/internal/docker"
	"github.com/openserverfirewall/osfw/internal/policy"
	"github.com/openserverfirewall/osfw/pkg/protocol"
)

func TestRenderNftRulesetWithDockerPreservesOutboundAndBlocksExternalIngress(t *testing.T) {
	p := policy.DefaultPolicy()
	p.Mode = "native"
	p.Ports.Inbound.TCP = []int{22, 80, 443}
	p.Ports.Outbound.TCP = []int{53, 80, 443}

	dCtx := docker.Info{
		Detected: true,
		Bridges:  []string{"docker0", "br-a1b2c3d4e5f6"},
		Subnets: []netip.Prefix{
			netip.MustParsePrefix("172.17.0.0/16"),
			netip.MustParsePrefix("172.17.1.0/24"), // overlapping sub-prefix inside docker set
		},
	}
	wl := []netip.Prefix{
		netip.MustParsePrefix("127.0.0.0/8"),
	}
	bans := []protocol.BanRequest{
		{Target: netip.MustParsePrefix("203.0.113.5/32"), Direction: protocol.DirectionBoth, Duration: time.Hour},
	}
	feeds := map[string][]netip.Prefix{
		"spamhaus": {netip.MustParsePrefix("198.51.100.0/24")},
	}

	out, err := RenderNftRulesetWithDocker(p, wl, bans, feeds, false, dCtx)
	if err != nil {
		t.Fatalf("RenderNftRulesetWithDocker failed: %v", err)
	}
	if strings.Contains(out, "flush ruleset") || strings.Contains(out, "DOCKER-USER") {
		t.Fatalf("must NEVER flush ruleset or hijack DOCKER-USER:\n%s", out)
	}
	// Docker subnets MUST live in separate @docker_subnets_v4 (never global unscoped @whitelist_v4).
	if strings.Contains(out, "set whitelist_v4 {\n        type ipv4_addr\n        flags interval\n        elements = { 127.0.0.0/8, 172.17.0.0/16 }") {
		t.Fatalf("Docker subnets must NOT be merged into global unscoped whitelist_v4:\n%s", out)
	}
	if strings.Contains(out, "172.17.1.0/24") {
		t.Fatalf("overlapping Docker sub-prefix must be coalesced:\n%s", out)
	}
	// oifname accept bypasses @block_* for DNAT'd published container ports and MUST NOT exist.
	if strings.Contains(out, `oifname "docker0" accept`) || strings.Contains(out, `oifname "br-a1b2c3d4e5f6" accept`) {
		t.Fatalf("oifname accept bypasses published-port drops and must be removed:\n%s", out)
	}
	// Must preserve container outbound, DNS, and inter-container traffic, plus block banned/feed IPs.
	for _, must := range []string{
		`set docker_subnets_v4 {`,
		`iifname "docker0" ip saddr @docker_subnets_v4 accept`,
		`chain forward {`,
		`ct state established,related accept`,
		`iifname "br-a1b2c3d4e5f6" accept`,
		`iifname "docker0" accept`,
		`ip saddr @block_both_v4 drop`,
		`ip saddr @feed_spamhaus_v4 drop`,
	} {
		if !strings.Contains(out, must) {
			t.Fatalf("missing Docker-safe clause %q in ruleset:\n%s", must, out)
		}
	}
}

func TestRenderNftRulesetWithDockerAndK8sPreroutingScoped(t *testing.T) {
	p := policy.DefaultPolicy()
	p.Mode = "k8s_safe"
	dCtx := docker.Info{
		Detected: true,
		Bridges:  []string{"docker0"},
		Subnets:  []netip.Prefix{netip.MustParsePrefix("172.17.0.0/16")},
	}
	out, err := RenderNftRulesetWithDocker(p, []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}, nil, nil, true, dCtx)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	preIdx := strings.Index(out, "chain prerouting {")
	inpIdx := strings.Index(out, "chain input {")
	if preIdx < 0 || inpIdx < 0 {
		t.Fatalf("expected both prerouting and input chains:\n%s", out)
	}
	pre := out[preIdx:inpIdx]
	if !strings.Contains(pre, `iifname "docker0" ip saddr @docker_subnets_v4 accept`) {
		t.Fatalf("prerouting chain must scope docker acceptance to bridge iifname:\n%s", pre)
	}
}
