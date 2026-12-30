package waap

import (
	"context"
	"net/netip"
	"testing"
	"time"
)

func TestNormalizeRouteAndBOLADetection(t *testing.T) {
	az := NewAnalyzer(4)
	lines := []string{
		`203.0.113.10 - - [30/Dec/2026:12:00:01 +0000] "GET /api/v1/users/101 HTTP/1.1" 200 120`,
		`203.0.113.10 - - [30/Dec/2026:12:00:02 +0000] "GET /api/v1/users/102 HTTP/1.1" 403 10`,
		`203.0.113.10 - - [30/Dec/2026:12:00:03 +0000] "GET /api/v1/users/103 HTTP/1.1" 403 10`,
		`203.0.113.10 - - [30/Dec/2026:12:00:04 +0000] "GET /api/v1/users/104 HTTP/1.1" 403 10`,
		`198.51.100.5 - - [30/Dec/2026:12:00:05 +0000] "GET /about HTTP/1.1" 200 500`,
		`198.51.100.5 - - [30/Dec/2026:12:00:06 +0000] "GET /api/old/secret HTTP/1.1" 404 10`,
		`198.51.100.5 - - [30/Dec/2026:12:00:07 +0000] "GET /api/old/secret HTTP/1.1" 404 10`,
		`198.51.100.5 - - [30/Dec/2026:12:00:08 +0000] "GET /api/old/secret HTTP/1.1" 404 10`,
	}
	for _, ln := range lines {
		az.FeedLine(ln)
	}
	rep := az.Report()
	if len(rep.APIEndpoints) != 2 {
		t.Fatalf("expected 2 API routes discovered, got %+v", rep.APIEndpoints)
	}
	if len(rep.BOLAFindings) != 1 || rep.BOLAFindings[0].IP != netip.MustParseAddr("203.0.113.10") || rep.BOLAFindings[0].DistinctIDs != 4 {
		t.Fatalf("expected BOLA finding for 203.0.113.10, got %+v", rep.BOLAFindings)
	}
	foundShadow := false
	for _, ep := range rep.APIEndpoints {
		if ep.Route == "/api/old/secret" && ep.ShadowRisk {
			foundShadow = true
		}
	}
	if !foundShadow {
		t.Fatalf("expected /api/old/secret flagged as shadow risk: %+v", rep.APIEndpoints)
	}
}

type fakeDNS struct {
	ptrs map[string][]string
	fwd  map[string][]netip.Addr
}

func (f fakeDNS) LookupAddr(_ context.Context, addr string) ([]string, error) {
	return f.ptrs[addr], nil
}
func (f fakeDNS) LookupIPAddr(_ context.Context, host string) ([]netip.Addr, error) {
	return f.fwd[host], nil
}

func TestBotVerifierFCrDNS(t *testing.T) {
	bv := NewBotVerifier(fakeDNS{
		ptrs: map[string][]string{
			"66.249.66.1":  {"crawl-66-249-66-1.googlebot.com."},
			"203.0.113.99": {"fake.attacker.example."},
		},
		fwd: map[string][]netip.Addr{
			"crawl-66-249-66-1.googlebot.com": {netip.MustParseAddr("66.249.66.1")},
		},
	}, time.Hour)
	now := time.Now().UTC()

	v, name := bv.Verify(context.Background(), netip.MustParseAddr("66.249.66.1"), "Mozilla/5.0 (compatible; Googlebot/2.1)", now)
	if v != BotVerdictVerified || name != "googlebot" {
		t.Fatalf("expected verified googlebot, got %s %s", v, name)
	}
	v2, _ := bv.Verify(context.Background(), netip.MustParseAddr("203.0.113.99"), "Googlebot/2.1", now)
	if v2 != BotVerdictSpoofed {
		t.Fatalf("expected spoofed googlebot, got %s", v2)
	}
	v3, _ := bv.Verify(context.Background(), netip.MustParseAddr("198.51.100.2"), "curl/8.0", now)
	if v3 != BotVerdictUnknown {
		t.Fatalf("expected unknown verdict for non-crawler UA, got %s", v3)
	}
}

func TestCustomWAAPRulesStrictAndMatch(t *testing.T) {
	bad := []byte("rules:\n  - id: x\n    path_prefix: /api\n    exec: rm\n")
	if _, err := LoadRuleSetYAML(bad); err == nil {
		t.Fatalf("expected unknown field rejected")
	}
	good := []byte(`
rules:
  - id: admin-login-probe
    path_prefix: /wp-login.php
    methods: [POST]
    status_codes: [401, 403]
    action: score
    severity: 25
`)
	rs, err := LoadRuleSetYAML(good)
	if err != nil {
		t.Fatal(err)
	}
	if r, ok := rs.Match("post", "/wp-login.php?x=1", 403); !ok || r.ID != "admin-login-probe" {
		t.Fatalf("expected rule match, got (%+v, %v)", r, ok)
	}
	if _, ok := rs.Match("GET", "/wp-login.php", 200); ok {
		t.Fatalf("expected GET 200 not to match POST 401/403 rule")
	}
}
