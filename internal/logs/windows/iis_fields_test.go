package winlogs

import (
	"net/netip"
	"testing"
	"time"
)

func TestParseIISDynamicFieldsAndTrustedXFF(t *testing.T) {
	now := time.Now()
	// Layout without cs(Referer), reordered columns, and with X-Forwarded-For!
	fields := ParseIISHeader("#Fields: date time c-ip cs-uri-stem sc-status X-Forwarded-For")
	if fields == nil {
		t.Fatal("expected parsed IIS fields map")
	}
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}

	line := "2026-12-30 12:00:00 10.0.0.5 /wp-login.php 401 203.0.113.88"
	ev, ok := ParseIISLineWithFields(line, fields, trusted, now)
	if !ok || ev.SourceIP.String() != "203.0.113.88" {
		t.Fatalf("expected trusted XFF client 203.0.113.88, got (%+v, %v)", ev, ok)
	}

	// Untrusted proxy spoofing XFF -> must return direct peer!
	spoof := "2026-12-30 12:00:00 203.0.113.99 /admin 403 127.0.0.1"
	ev2, ok2 := ParseIISLineWithFields(spoof, fields, trusted, now)
	if !ok2 || ev2.SourceIP.String() != "203.0.113.99" {
		t.Fatalf("expected spoofed XFF ignored (203.0.113.99), got (%+v, %v)", ev2, ok2)
	}
}
