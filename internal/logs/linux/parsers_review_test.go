package linuxlogs

import (
	"net/netip"
	"testing"
	"time"
)

func TestParserReviewFixes(t *testing.T) {
	p := NewParser([]netip.Prefix{netip.MustParsePrefix("10.42.0.0/16")})
	now := time.Now()

	// C6: k8s_json HTTP 200 OK must NOT produce a SecurityEvent!
	if ev, ok := p.ParseLine("k8s_json", `{"remote_addr":"203.0.113.99","status":200,"uri":"/"}`, now); ok {
		t.Fatalf("C6: HTTP 200 must never trigger event, got %+v", ev)
	}
	// I5: Exim fake hostname [1.2.3.4] before real [203.0.113.77] must pick real attacker IP!
	ev, ok := p.ParseLine("mail", `2026-12-30 authenticator failed for (fake[1.2.3.4]) [203.0.113.77]: 535`, now)
	if !ok || ev.SourceIP.String() != "203.0.113.77" {
		t.Fatalf("I5: expected real attacker IP 203.0.113.77, got (%+v, %v)", ev, ok)
	}
	// I5: Apache 2.4 ModSecurity prefix [client ip:port]
	ev2, ok2 := p.ParseLine("modsecurity", `[client 203.0.113.88:54321] ModSecurity: Access denied with code 403 [id "942100"]`, now)
	if !ok2 || ev2.SourceIP.String() != "203.0.113.88" {
		t.Fatalf("I5: expected Apache 2.4 ModSec IP 203.0.113.88, got (%+v, %v)", ev2, ok2)
	}
}
