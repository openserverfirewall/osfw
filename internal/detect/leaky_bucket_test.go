package detect

import (
	"net/netip"
	"testing"
	"time"

	"github.com/openserverfirewall/osfw/pkg/protocol"
)

func TestLeakyBucketOverflowLeakAndCap(t *testing.T) {
	eng, err := NewLeakyBucketEngine([]Scenario{
		{ID: "ssh-burst", Service: "sshd", Filter: "login_failure", GroupBy: "ip", Capacity: 3, LeakRate: 10 * time.Second, Severity: 40},
		{ID: "ja4-scrape", Service: "httpd", Filter: "http_probe", GroupBy: "ip+ja4", Capacity: 5, LeakRate: 30 * time.Second, Severity: 35},
	}, 20)
	if err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	ev := protocol.SecurityEvent{SourceIP: netip.MustParseAddr("203.0.113.10"), Service: "sshd", EventType: "login_failure"}

	// 3 rapid hits -> overflow on 3rd!
	if over, _, _ := eng.Eval(ev, now); over {
		t.Fatalf("hit 1 must not overflow")
	}
	if over, _, _ := eng.Eval(ev, now.Add(time.Second)); over {
		t.Fatalf("hit 2 must not overflow")
	}
	if over, id, sev := eng.Eval(ev, now.Add(2*time.Second)); !over || id != "ssh-burst" || sev != 40 {
		t.Fatalf("hit 3 must overflow ssh-burst (40), got (%v, %q, %d)", over, id, sev)
	}

	// Spaced hits leak and do NOT overflow!
	ev2 := protocol.SecurityEvent{SourceIP: netip.MustParseAddr("203.0.113.20"), Service: "sshd", EventType: "login_failure"}
	for i := 0; i < 5; i++ {
		if over, _, _ := eng.Eval(ev2, now.Add(time.Duration(i)*15*time.Second)); over {
			t.Fatalf("spaced hit %d should have leaked and not overflowed", i)
		}
	}

	// Single JA4 hit must NOT overflow!
	ja4Ev := protocol.SecurityEvent{
		SourceIP:  netip.MustParseAddr("203.0.113.30"),
		Service:   "httpd",
		EventType: "http_probe",
		Fields:    map[string]string{"ja4": "t13d1516h2_8daaf6152771_e5627efa2ab1"},
	}
	if over, _, _ := eng.Eval(ja4Ev, now); over {
		t.Fatalf("single JA4 hit must not overflow")
	}
}
