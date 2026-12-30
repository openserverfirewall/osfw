package modsec

import (
	"net/netip"
	"testing"
	"time"
)

func TestParseJSONAuditAndCRSCategory(t *testing.T) {
	raw := `{"transaction":{"client_ip":"203.0.113.55","request":{"uri":"/search?q=1+OR+1=1"},"response":{"http_code":403},"messages":[{"message":"SQL Injection Attack Detected","details":{"ruleId":"942100","tags":["attack-sqli"]}}]}}`
	ev, ok := ParseJSONAuditLine(raw, time.Now().UTC())
	if !ok {
		t.Fatalf("expected JSON audit event parsed")
	}
	if ev.ClientIP != netip.MustParseAddr("203.0.113.55") || ev.RuleID != "942100" || ev.Category != "SQLi" || ev.Action != "deny" {
		t.Fatalf("unexpected parsed audit event: %+v", ev)
	}
	se := ev.ToSecurityEvent()
	if se.Severity != 35 || se.Fields["category"] != "SQLi" {
		t.Fatalf("unexpected SecurityEvent: %+v", se)
	}
}

func TestParseErrorLineAndExclusionSuggestions(t *testing.T) {
	ln := `[Mon Dec 30 12:00:00 2026] [security2:error] [client 198.51.100.77:54321] ModSecurity: Access denied with code 403. [id "941100"] [msg "XSS Filter"]`
	ev, ok := ParseErrorLine(ln, time.Now().UTC())
	if !ok || ev.RuleID != "941100" || ev.Category != "XSS" || ev.Action != "deny" {
		t.Fatalf("unexpected error line parse: (%+v, %v)", ev, ok)
	}
	var batch []AuditEvent
	for i := 1; i <= 4; i++ {
		batch = append(batch, AuditEvent{
			ClientIP: netip.AddrFrom4([4]byte{203, 0, 113, byte(i)}),
			RuleID:   "941100",
		})
	}
	sugs := SuggestExclusions(batch, 3)
	if len(sugs) != 1 || sugs[0].Snippet != "SecRuleRemoveById 941100  # review false positives before enabling" {
		t.Fatalf("expected exclusion suggestion for 941100, got %+v", sugs)
	}
}
