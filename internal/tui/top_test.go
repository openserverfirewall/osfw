package tui

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/openserverfirewall/osfw/internal/advisory"
	"github.com/openserverfirewall/osfw/internal/auditcheck"
	"github.com/openserverfirewall/osfw/internal/correlate"
	"github.com/openserverfirewall/osfw/internal/docker"
)

func TestRenderFrameContainsAllSections(t *testing.T) {
	out := RenderFrame(Snapshot{
		Version:     "0.5.0",
		Mode:        "native",
		DryRun:      false,
		RingLen:     4,
		TrackedIPs:  2,
		Docker:      docker.Info{Detected: true, Bridges: []string{"docker0"}, Subnets: []netip.Prefix{netip.MustParsePrefix("172.17.0.0/16")}},
		TopThreats:  []correlate.IPSummary{{IP: netip.MustParseAddr("203.0.113.5"), Score: 82.5, Layers: []string{"httpd", "sshd"}, Recidivism: 1, LastAction: "temp_ban"}},
		Advisories:  []advisory.Finding{{Component: "php", Version: "8.2.15", FixedVersion: "8.2.20", Severity: "critical", ID: "CVE-2024-4577"}},
		Score:       &auditcheck.Report{Percent: 85, Grade: "A"},
		PendingID:   "chg-123",
		UpdatedAt:   time.Date(2026, 12, 30, 14, 0, 0, 0, time.UTC),
	}, false, false)

	for _, want := range []string{
		"OSFW (0.5.0)", "ENFORCING", "A (85/100)", "chg-123",
		"docker0", "203.0.113.5", "82.5", "temp_ban", "CVE-2024-4577", "8.2.20",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in TUI frame:\n%s", want, out)
		}
	}
}
