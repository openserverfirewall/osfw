package winfw

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/openserverfirewall/osfw/internal/ipc"
	"github.com/openserverfirewall/osfw/pkg/protocol"
)

func TestWindowsRuleScopingAndSDDL(t *testing.T) {
	if ipc.AdminPipeSDDL != "D:P(A;;GA;;;SY)(A;;GA;;;BA)" {
		t.Fatalf("unexpected Named Pipe SDDL: %q", ipc.AdminPipeSDDL)
	}
	p := netip.MustParsePrefix("203.0.113.5/32")
	name := RuleNameFor(p, protocol.DirectionBoth)
	if !strings.HasPrefix(name, "nlkfw-block-") {
		t.Fatalf("rule name must be scoped with nlkfw-block-, got %q", name)
	}

	both := BuildNetshAddArgs(protocol.BanRequest{Target: p, Direction: protocol.DirectionBoth})
	if len(both) != 2 {
		t.Fatalf("DirectionBoth must produce 2 netsh rules (in+out), got %d", len(both))
	}
	inbound := BuildNetshAddArgs(protocol.BanRequest{Target: p, Direction: protocol.DirectionInbound})
	if len(inbound) != 1 || !strings.Contains(strings.Join(inbound[0], " "), "dir=in") {
		t.Fatalf("DirectionInbound must produce 1 dir=in rule, got %v", inbound)
	}
	del := BuildNetshDeleteArgs(p, protocol.DirectionBoth)
	if len(del) != 2 || !strings.Contains(strings.Join(del[0], " "), "nlkfw-block-") {
		t.Fatalf("delete args must strictly target nlkfw-block-* rules, got %v", del)
	}
}
