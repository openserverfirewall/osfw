package linuxfw

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/snowsoft/trustwall/internal/docker"
	"github.com/snowsoft/trustwall/internal/policy"
	"github.com/snowsoft/trustwall/pkg/protocol"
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
			netip.MustParsePrefix("10.200.0.0/24"),
		},
	}
	wl := []netip.Prefix{
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("10.0.0.0/8"), // intentionally overlaps 10.200.0.0/24!
	}
	bans := []protocol.BanRequest{
		{Target: netip.MustParsePrefix("203.0.113.5/32"), Direction: protocol.DirectionBoth, Duration: time.Hour},
	}

	out, err := RenderNftRulesetWithDocker(p, wl, bans, nil, false, dCtx)
	if err != nil {
		t.Fatalf("RenderNftRulesetWithDocker failed: %v", err)
	}
	if strings.Contains(out, "flush ruleset") || strings.Contains(out, "DOCKER-USER") {
		t.Fatalf("must NEVER flush ruleset or hijack DOCKER-USER:\n%s", out)
	}
	// Overlapping 10.200.0.0/24 must be coalesced into 10.0.0.0/8!
	if strings.Contains(out, "10.200.0.0/24") {
		t.Fatalf("expected overlapping Docker subnet coalesced:\n%s", out)
	}
	// Must preserve container outbound, DNS, and inter-container traffic!
	for _, must := range []string{
		`chain forward {`,
		`iifname "docker0" accept`,
		`oifname "docker0" accept`,
		`iifname "br-a1b2c3d4e5f6" accept`,
		`oifname "br-a1b2c3d4e5f6" accept`,
		`ip saddr @block_both_v4 drop`,
	} {
		if !strings.Contains(out, must) {
			t.Fatalf("missing Docker-safe clause %q in ruleset:\n%s", must, out)
		}
	}
}
