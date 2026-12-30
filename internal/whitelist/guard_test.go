package whitelist

import (
	"net/netip"
	"os"
	"strings"
	"testing"
)

func TestGuardZeroToleranceProtections(t *testing.T) {
	g, err := New(Config{
		StaticIPs:         []string{"198.51.100.10", "2001:db8::1"},
		StaticCIDRs:       []string{"198.51.101.0/24"},
		IncludeLoopback:   true,
		K8sProtectedCIDRs: []string{"10.42.0.0/16", "10.43.0.0/16"},
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	protectedCases := []struct {
		name   string
		prefix string
	}{
		{"loopback v4", "127.0.0.1/32"},
		{"loopback v4 range", "127.5.6.7/32"},
		{"loopback v6", "::1/128"},
		{"static v4", "198.51.100.10/32"},
		{"static v6", "2001:db8::1/128"},
		{"static cidr member", "198.51.101.55/32"},
		{"mapped loopback v6", "::ffff:127.0.0.1/128"},
		{"mapped static v6 subnet overlap", "::ffff:198.51.100.0/120"},
		{"wide mapped v6 space", "::ffff:0:0/96"},
		{"supernet covering v4", "0.0.0.0/0"},
		{"supernet covering v6", "::/0"},
		{"supernet overlapping k8s", "10.42.0.0/15"},
	}

	for _, tc := range protectedCases {
		t.Run(tc.name, func(t *testing.T) {
			p := netip.MustParsePrefix(tc.prefix)
			ok, reason := g.IsProtectedPrefix(p)
			if !ok || reason == "" {
				t.Fatalf("expected %s to be protected, got ok=%v reason=%q", tc.prefix, ok, reason)
			}
		})
	}

	t.Run("unprotected public ip allowed to ban", func(t *testing.T) {
		p := netip.MustParsePrefix("203.0.113.42/32")
		if ok, reason := g.IsProtectedPrefix(p); ok {
			t.Fatalf("expected %s to NOT be protected, got reason=%q", p, reason)
		}
	})
}

func TestGuardDynamicRefreshAndFailClosed(t *testing.T) {
	g, err := New(Config{IncludeLoopback: true})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	g.MarkDynamicInitFailed("k8s")
	if !g.FailClosed() {
		t.Fatalf("expected FailClosed() true when required dynamic source never loaded")
	}

	if err := g.SetDynamic("k8s", []netip.Prefix{netip.MustParsePrefix("10.42.0.0/16")}); err != nil {
		t.Fatalf("SetDynamic failed: %v", err)
	}
	if g.FailClosed() {
		t.Fatalf("expected FailClosed() false after dynamic source loaded")
	}

	// Simulate refresh failure after initial load -> keep last-known-good
	g.MarkDynamicRefreshFailed("k8s")
	if g.FailClosed() {
		t.Fatalf("expected FailClosed() to remain false on refresh failure with last-known-good")
	}
	if ok, _ := g.IsProtectedPrefix(netip.MustParsePrefix("10.42.1.5/32")); !ok {
		t.Fatalf("expected last-known-good entry to remain protected")
	}
}

func TestGuardActiveSessionsOnlyForPolicyChange(t *testing.T) {
	g, err := New(Config{IncludeLoopback: true})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	sessionIP := netip.MustParsePrefix("203.0.113.77/32")
	g.SetActiveSessions([]netip.Addr{sessionIP.Addr()})

	if ok, _ := g.IsProtectedPrefix(sessionIP); ok {
		t.Fatalf("active session IP must NOT unconditionally block auto-bans")
	}
	if ok, _ := g.IsProtectedForPolicyChange(sessionIP); !ok {
		t.Fatalf("expected active session IP to be protected during policy change")
	}

	g.ClearActiveSessions()
	if ok, _ := g.IsProtectedForPolicyChange(sessionIP); ok {
		t.Fatalf("expected session IP to no longer be protected after clear")
	}
}

func TestGuardNoHardcodedCompanyIP(t *testing.T) {
	raw, err := os.ReadFile("guard.go")
	if err != nil {
		t.Fatalf("read guard.go: %v", err)
	}
	if strings.Contains(string(raw), "194.36.87.173") {
		t.Fatalf("hardcoded company IP must not appear in open-source guard.go")
	}
}
