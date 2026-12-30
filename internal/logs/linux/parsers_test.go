package linuxlogs

import (
	"net/netip"
	"testing"
	"time"
)

func TestExtractClientIPRejectsSpoofedXFF(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("10.42.0.0/16")}

	// Untrusted direct peer spoofing 127.0.0.1 in XFF -> MUST return direct peer!
	got := ExtractClientIP(netip.MustParseAddr("203.0.113.9"), "127.0.0.1, 10.42.0.1", trusted)
	if got != netip.MustParseAddr("203.0.113.9") {
		t.Fatalf("expected spoofed XFF ignored (203.0.113.9), got %s", got)
	}

	// Trusted proxy -> return right-most untrusted hop
	got2 := ExtractClientIP(netip.MustParseAddr("10.42.0.5"), "1.1.1.1, 198.51.100.44, 10.42.0.9", trusted)
	if got2 != netip.MustParseAddr("198.51.100.44") {
		t.Fatalf("expected right-most untrusted hop 198.51.100.44, got %s", got2)
	}
}

func TestParsersCoverLinuxServicesAndK8sJSON(t *testing.T) {
	p := NewParser([]netip.Prefix{netip.MustParsePrefix("10.42.0.0/16")})
	now := time.Now()

	cases := []struct {
		service string
		line    string
		wantIP  string
	}{
		{"sshd", "Dec 30 12:00:01 host sshd-session[123]: Failed password for invalid user admin from 203.0.113.10 port 51234 ssh2", "203.0.113.10"},
		{"directadmin", "2026:12:30-12:00:01: Failed Login Attempt: admin 203.0.113.11", "203.0.113.11"},
		{"mail", "Dec 30 12:00:01 host dovecot[99]: auth failed: user=info from=203.0.113.12", "203.0.113.12"},
		{"modsecurity", "ModSecurity: Access denied with code 403 [id \"942100\"] [client 203.0.113.13]", "203.0.113.13"},
		{"k8s_json", `{"remote_addr":"10.42.0.8","x_forwarded_for":"203.0.113.14","status":401,"uri":"/wp-login.php"}`, "203.0.113.14"},
		{"k8s_json", `{"remote_addr":"203.0.113.15","x_forwarded_for":"127.0.0.1","status":403}`, "203.0.113.15"},
	}
	for _, tc := range cases {
		ev, ok := p.ParseLine(tc.service, tc.line, now)
		if !ok {
			t.Fatalf("service %s failed to parse %q", tc.service, tc.line)
		}
		if ev.SourceIP.String() != tc.wantIP {
			t.Fatalf("service %s expected IP %s, got %s", tc.service, tc.wantIP, ev.SourceIP)
		}
	}
}
