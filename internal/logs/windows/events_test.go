package winlogs

import (
	"testing"
	"time"
)

func TestParseWindowsEventXML(t *testing.T) {
	now := time.Now()

	ev4625 := []byte(`<Event><System><EventID>4625</EventID></System><EventData><Data Name="IpAddress">203.0.113.10</Data><Data Name="LogonType">10</Data></EventData></Event>`)
	e1, ok := ParseEventXML(ev4625, now)
	if !ok || e1.SourceIP.String() != "203.0.113.10" || e1.Service != "rdp" {
		t.Fatalf("expected RDP 4625 event, got (%+v, %v)", e1, ok)
	}

	ev4625Empty := []byte(`<Event><System><EventID>4625</EventID></System><EventData><Data Name="IpAddress">-</Data><Data Name="LogonType">10</Data></EventData></Event>`)
	if _, ok := ParseEventXML(ev4625Empty, now); ok {
		t.Fatalf("4625 with IpAddress='-' must return false")
	}

	ev1149 := []byte(`<Event><System><EventID>1149</EventID></System><UserData><EventXML><Param1>admin</Param1><Param3>203.0.113.11</Param3></EventXML></UserData></Event>`)
	e2, ok := ParseEventXML(ev1149, now)
	if !ok || e2.SourceIP.String() != "203.0.113.11" || e2.EventType != "rdp_auth_attempt" {
		t.Fatalf("expected RDP 1149 event, got (%+v, %v)", e2, ok)
	}

	ev4771 := []byte(`<Event><System><EventID>4771</EventID></System><EventData><Data Name="IpAddress">::ffff:203.0.113.12</Data></EventData></Event>`)
	e3, ok := ParseEventXML(ev4771, now)
	if !ok || e3.SourceIP.String() != "203.0.113.12" || e3.Service != "kerberos" {
		t.Fatalf("expected Kerberos 4771 event, got (%+v, %v)", e3, ok)
	}
}

func TestParseIISW3CLine(t *testing.T) {
	now := time.Now()
	if _, ok := ParseIISLine("2026-12-30 12:00:00 10.0.0.1 GET /index.html - 443 - 203.0.113.20 Mozilla - 200 0 0 12", nil, now); ok {
		t.Fatalf("HTTP 200 must NOT emit event")
	}
	ev, ok := ParseIISLine("2026-12-30 12:00:00 10.0.0.1 POST /wp-login.php - 443 - 203.0.113.21 Mozilla - 401 0 0 12", nil, now)
	if !ok || ev.SourceIP.String() != "203.0.113.21" {
		t.Fatalf("expected IIS 401 event, got (%+v, %v)", ev, ok)
	}
}
