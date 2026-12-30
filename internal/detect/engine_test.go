package detect

import (
	"net/netip"
	"regexp"
	"testing"
	"time"

	"github.com/openserverfirewall/osfw/internal/updater"
	"github.com/openserverfirewall/osfw/pkg/protocol"
)

func TestEngineFeedRulesAndRateWindow(t *testing.T) {
	eng := NewEngine(Config{
		RateThreshold: 3,
		RateWindow:    10 * time.Second,
	})
	eng.SetFeedRules([]updater.CompiledRule{
		{
			Rule:   protocol.FeedSignatureRule{ID: "ssh-brute", Service: "sshd", Pattern: "Failed password", Severity: 25},
			Regexp: regexp.MustCompile("Failed password"),
		},
	})

	sev, ruleID, ok := eng.MatchLine("sshd", "Failed password for root from 203.0.113.5")
	if !ok || sev != 25 || ruleID != "ssh-brute" {
		t.Fatalf("expected match (25, ssh-brute, true), got (%d, %s, %v)", sev, ruleID, ok)
	}
	if _, _, ok := eng.MatchLine("httpd", "Failed password"); ok {
		t.Fatalf("service mismatch must not match")
	}

	now := time.Now()
	ip := netip.MustParseAddr("203.0.113.5")
	if eng.CheckRate(ip, "sshd", now) {
		t.Fatalf("hit 1 must not trigger")
	}
	if eng.CheckRate(ip, "sshd", now.Add(time.Second)) {
		t.Fatalf("hit 2 must not trigger")
	}
	if !eng.CheckRate(ip, "sshd", now.Add(2*time.Second)) {
		t.Fatalf("hit 3 must trigger threshold=3")
	}
}
