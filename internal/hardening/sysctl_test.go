package hardening

import (
	"strings"
	"testing"
)

type fakeSysctlProbe map[string]string

func (f fakeSysctlProbe) ReadFile(p string) (string, bool) { v, ok := f[p]; return v, ok }

func TestCheckSysctlAndDropIn(t *testing.T) {
	checks := CheckSysctl(fakeSysctlProbe{
		"/proc/sys/net/ipv4/conf/all/rp_filter":        "0",
		"/proc/sys/net/ipv4/tcp_syncookies":              "1",
		"/proc/sys/net/ipv4/conf/all/accept_redirects":   "1",
		"/proc/sys/kernel/kptr_restrict":                 "2",
	})
	if len(checks) != 4 {
		t.Fatalf("expected 4 checks evaluated, got %+v", checks)
	}
	drop := RenderSysctlDropIn(checks)
	if !strings.Contains(drop, "net.ipv4.conf.all.rp_filter = 1") || !strings.Contains(drop, "net.ipv4.conf.all.accept_redirects = 0") {
		t.Fatalf("expected failed params in drop-in:\n%s", drop)
	}
	if strings.Contains(drop, "tcp_syncookies") || strings.Contains(drop, "kptr_restrict") {
		t.Fatalf("passing params must not appear in drop-in:\n%s", drop)
	}
}
