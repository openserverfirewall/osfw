package correlate

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/openserverfirewall/osfw/internal/whitelist"
	"github.com/openserverfirewall/osfw/pkg/protocol"
)

func TestCrossLayerMultiplierDecayAndRecidivism(t *testing.T) {
	guard, _ := whitelist.New(whitelist.Config{IncludeLoopback: true})
	eng := New(Config{
		HalfLife:         30 * time.Minute,
		TempBanThreshold: 70,
		PermBanThreshold: 95,
		TempBanTTL:       time.Hour,
		SubnetAutoBan:    false,
		SubnetThreshold:  100,
		Direction:        protocol.DirectionBoth,
		MaxTrackedIPs:    1000,
	}, guard)

	base := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	attacker := netip.MustParseAddr("203.0.113.10")

	// Single layer: 25 + 25 = 50 (below 70)
	d1 := eng.Process(protocol.SecurityEvent{SourceIP: attacker, Service: "sshd", Severity: 25}, base)
	if d1.Action != "none" {
		t.Fatalf("expected none after 1 hit, got %+v", d1)
	}
	// Second layer (httpd): base=50, M(2) = 1.6 -> 80 >= 70 -> temp_ban!
	d2 := eng.Process(protocol.SecurityEvent{SourceIP: attacker, Service: "httpd", Severity: 25}, base.Add(time.Minute))
	if d2.Action != "temp_ban" || d2.Request == nil || d2.Request.Direction != protocol.DirectionBoth {
		t.Fatalf("expected cross-layer temp_ban with DirectionBoth, got %+v", d2)
	}

	// Half-life decay check on fresh IP
	decayIP := netip.MustParseAddr("203.0.113.20")
	eng.Process(protocol.SecurityEvent{SourceIP: decayIP, Service: "sshd", Severity: 40}, base)
	afterHalf := eng.ScoreOf(decayIP, base.Add(30*time.Minute))
	if afterHalf < 19.5 || afterHalf > 20.5 {
		t.Fatalf("expected decayed score ~20 after 30m half-life, got %.2f", afterHalf)
	}

	// Recidivism escalates repeat offender to perm_ban
	d3 := eng.Process(protocol.SecurityEvent{SourceIP: attacker, Service: "mail", Severity: 35}, base.Add(2*time.Minute))
	if d3.Action != "perm_ban" {
		t.Fatalf("expected recidivism/multi-layer perm_ban, got %+v", d3)
	}
}

func TestSubnetSprayDefaultDoesNotAutoBanCIDR(t *testing.T) {
	guard, _ := whitelist.New(whitelist.Config{IncludeLoopback: true})
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)

	engScoreOnly := New(Config{
		HalfLife:         30 * time.Minute,
		TempBanThreshold: 70,
		PermBanThreshold: 95,
		TempBanTTL:       time.Hour,
		SubnetAutoBan:    false,
		SubnetThreshold:  80,
		Direction:        protocol.DirectionBoth,
	}, guard)

	var last Decision
	for i := 1; i <= 20; i++ {
		ip := netip.MustParseAddr(fmt.Sprintf("203.0.113.%d", i))
		last = engScoreOnly.Process(protocol.SecurityEvent{SourceIP: ip, Service: "sshd", Severity: 15}, now)
		if last.Request != nil && last.Request.Target.Bits() != 32 {
			t.Fatalf("with SubnetAutoBan=false must never emit CIDR ban, got %s", last.Request.Target)
		}
	}

	engAuto := New(Config{
		HalfLife:         30 * time.Minute,
		TempBanThreshold: 70,
		PermBanThreshold: 95,
		TempBanTTL:       time.Hour,
		SubnetAutoBan:    true,
		SubnetThreshold:  80,
		Direction:        protocol.DirectionBoth,
	}, guard)
	sawSubnetBan := false
	for i := 1; i <= 20; i++ {
		ip := netip.MustParseAddr(fmt.Sprintf("198.51.100.%d", i))
		d := engAuto.Process(protocol.SecurityEvent{SourceIP: ip, Service: "sshd", Severity: 15}, now)
		if d.Request != nil && d.Request.Target.Bits() == 24 {
			sawSubnetBan = true
			break
		}
	}
	if !sawSubnetBan {
		t.Fatalf("expected /24 subnet ban when SubnetAutoBan=true")
	}
}

func TestProtectedIPNeverBannedAndMaxTrackedCap(t *testing.T) {
	guard, _ := whitelist.New(whitelist.Config{IncludeLoopback: true})
	eng := New(Config{
		TempBanThreshold: 10,
		PermBanThreshold: 20,
		MaxTrackedIPs:    100,
	}, guard)
	now := time.Now()
	d := eng.Process(protocol.SecurityEvent{SourceIP: netip.MustParseAddr("127.0.0.1"), Service: "sshd", Severity: 99}, now)
	if d.Action != "none" {
		t.Fatalf("protected IP must always yield none, got %+v", d)
	}
	for i := 0; i < 250; i++ {
		ip := netip.AddrFrom4([4]byte{192, 0, 2, byte(i % 250)})
		if i >= 250 {
			break
		}
		eng.Process(protocol.SecurityEvent{SourceIP: ip, Service: "httpd", Severity: 1}, now.Add(time.Duration(i)*time.Millisecond))
	}
	eng.Prune(now.Add(time.Second))
	if eng.TrackedCount() > 100 {
		t.Fatalf("expected TrackedCount <= 100 after prune, got %d", eng.TrackedCount())
	}
}
