package policy

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestImportCSFHandlesMessyFilesAndReportsUnsupported(t *testing.T) {
	dir := t.TempDir()

	// Include UTF-8 BOM, CRLF endings, inline comments, port ranges, and unsupported directives.
	csfConf := "\xef\xbb\xbf" +
		"# Sample CSF config\r\n" +
		"TCP_IN = \"22,80,443,8080:8082\" # web & apps\r\n" +
		"TCP_OUT = \"53,80,443\"\r\n" +
		"UDP_IN = \"53\"\r\n" +
		"PORTFLOOD = \"443;tcp;40;5\"\r\n" +
		"CONNLIMIT = \"80;100\"\r\n" +
		"SYNFLOOD = \"1\"\r\n" +
		"CC_DENY = \"XX,YY\"\r\n" +
		"LF_SSHD = \"5\"\r\n" +
		"PT_USERMEM = \"256\"\r\n" +
		"URLGET = \"2\"\r\n"

	csfAllow := "tcp|in|d=22|s=198.51.100.10 # admin office\r\n" +
		"198.51.101.0/24\r\n"
	csfDeny := "203.0.113.55 # scanner\r\n"
	csfIgnore := "198.51.100.20\r\n"

	if err := os.WriteFile(filepath.Join(dir, "csf.conf"), []byte(csfConf), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(dir, "csf.allow"), []byte(csfAllow), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "csf.deny"), []byte(csfDeny), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "csf.ignore"), []byte(csfIgnore), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "csf.redirect"), []byte("1.2.3.4|80|5.6.7.8|80|tcp\r\n"), 0o600)

	rep, err := ImportCSF(dir)
	if err != nil {
		t.Fatalf("ImportCSF failed: %v", err)
	}
	if !rep.Policy.DryRun {
		t.Fatalf("imported policy MUST default to DryRun=true")
	}
	if rep.Policy.Mode != "native" || rep.Policy.Bans.Direction != "both" {
		t.Fatalf("unexpected mode/direction: %s / %s", rep.Policy.Mode, rep.Policy.Bans.Direction)
	}
	for _, port := range []int{22, 80, 443, 8080, 8081, 8082} {
		if !slices.Contains(rep.Policy.Ports.Inbound.TCP, port) {
			t.Fatalf("missing imported TCP_IN port %d in %v", port, rep.Policy.Ports.Inbound.TCP)
		}
	}
	if len(rep.Policy.Limits.PortFlood) != 1 || rep.Policy.Limits.PortFlood[0].Port != 443 || rep.Policy.Limits.PortFlood[0].Max != 40 {
		t.Fatalf("unexpected PORTFLOOD import: %+v", rep.Policy.Limits.PortFlood)
	}
	if len(rep.Policy.Limits.ConnLimit) != 1 || rep.Policy.Limits.ConnLimit[0].Port != 80 || rep.Policy.Limits.ConnLimit[0].Max != 100 {
		t.Fatalf("unexpected CONNLIMIT import: %+v", rep.Policy.Limits.ConnLimit)
	}
	if !rep.Policy.Limits.SynFlood.Enabled {
		t.Fatalf("expected SYNFLOOD enabled")
	}
	if !slices.Contains(rep.Policy.GeoIP.DenyCountries, "XX") || !slices.Contains(rep.Policy.GeoIP.DenyCountries, "YY") {
		t.Fatalf("expected CC_DENY countries XX, YY; got %v", rep.Policy.GeoIP.DenyCountries)
	}
	if !slices.Contains(rep.Policy.Whitelist.StaticIPs, "198.51.100.10") || !slices.Contains(rep.Policy.Whitelist.StaticCIDRs, "198.51.101.0/24") {
		t.Fatalf("expected csf.allow IPs/CIDRs imported, got %+v", rep.Policy.Whitelist)
	}
	if !slices.Contains(rep.Policy.Whitelist.StaticIPs, "198.51.100.20") {
		t.Fatalf("expected csf.ignore IP imported")
	}
	manual := strings.Join(rep.ManualReview, "\n")
	if !strings.Contains(manual, "PT_USERMEM") || !strings.Contains(manual, "URLGET") || !strings.Contains(manual, "csf.redirect") {
		t.Fatalf("expected PT_USERMEM, URLGET, csf.redirect in ManualReview, got:\n%s", manual)
	}
}
