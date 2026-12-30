package linuxlogs

import (
	"net/netip"
	"testing"
	"time"
)

func TestM3ParsersCorazaDirectAdminAltAndK8sPort(t *testing.T) {
	p := NewParser([]netip.Prefix{netip.MustParsePrefix("10.42.0.0/16")})
	now := time.Now()

	cases := []struct {
		service string
		line    string
		wantIP  string
	}{
		{"coraza", `{"client_ip":"203.0.113.50","rule_id":"942100","action":"deny"}`, "203.0.113.50"},
		{"directadmin", `'203.0.113.51' 5 failed login attempts. Account 'admin'`, "203.0.113.51"},
		{"k8s_json", `{"remote_addr":"10.42.0.5:49122","x_forwarded_for":"203.0.113.52","status":403}`, "203.0.113.52"},
		{"plesk", `Failed login attempt from IP 203.0.113.53`, "203.0.113.53"},
	}
	for _, tc := range cases {
		ev, ok := p.ParseLine(tc.service, tc.line, now)
		if !ok || ev.SourceIP.String() != tc.wantIP {
			t.Fatalf("service %s expected IP %s, got (%+v, %v)", tc.service, tc.wantIP, ev, ok)
		}
	}
}
