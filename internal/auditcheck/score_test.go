package auditcheck

import (
	"net/netip"
	"testing"

	"github.com/openserverfirewall/osfw/internal/advisory"
	"github.com/openserverfirewall/osfw/internal/docker"
	"github.com/openserverfirewall/osfw/internal/policy"
)

type fakeProbe map[string]string

func (f fakeProbe) ReadFile(p string) (string, bool) { v, ok := f[p]; return v, ok }

func TestEvaluateHardenedHostGetsAPlus(t *testing.T) {
	p := policy.DefaultPolicy()
	p.DryRun = false
	p.Mode = "native"
	p.Limits.SynFlood = policy.SynFloodConfig{Enabled: true, Rate: 100, Burst: 200}

	rep := Evaluate(Input{
		Policy: p,
		Docker: docker.Info{Detected: true, Bridges: []string{"docker0"}, Subnets: []netip.Prefix{netip.MustParsePrefix("172.17.0.0/16")}},
		Probe: fakeProbe{
			"/etc/ssh/sshd_config": "PermitRootLogin no\nPasswordAuthentication no\n",
		},
	})
	if rep.Percent != 100 || rep.Grade != "A+" || rep.Failed != 0 || rep.Warnings != 0 {
		t.Fatalf("expected 100%% A+ with zero issues, got %+v", rep)
	}
}

func TestEvaluateVulnerableHostDropsScoreAndGivesRecommendations(t *testing.T) {
	p := policy.DefaultPolicy()
	p.DryRun = true
	p.Updates.Binary.SoakPeriod = "1h"
	p.Updates.Binary.AllowEmergencyBypass = true

	rep := Evaluate(Input{
		Policy:      p,
		CsgetActive: true,
		Findings: []advisory.Finding{
			{ID: "PHP-EOL", Component: "php", Version: "7.4.33", Severity: "high"},
			{ID: "CVE-2024-4577", Component: "php", Version: "8.1.20", Severity: "critical"},
		},
		Probe: fakeProbe{
			"/etc/ssh/sshd_config": "PermitRootLogin yes\nPasswordAuthentication yes\n",
		},
	})
	if rep.Percent >= 60 || rep.Failed < 3 || len(rep.Recommendations) < 4 {
		t.Fatalf("expected low score with actionable recommendations, got %+v", rep)
	}
}
