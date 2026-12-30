package core

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/snowsoft/trustwall/internal/audit"
	"github.com/snowsoft/trustwall/internal/docker"
	"github.com/snowsoft/trustwall/internal/firewall"
	"github.com/snowsoft/trustwall/internal/policy"
	"github.com/snowsoft/trustwall/internal/store"
)

func TestV02DockerWhitelistAndAdvisoryVirtualPatch(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "access.log")
	_ = os.WriteFile(logPath, []byte(
		"203.0.113.88 - - [30/Dec/2026:12:00:01 +0000] \"GET /.env HTTP/1.1\" 404 123\n"+
			"203.0.113.88 - - [30/Dec/2026:12:00:02 +0000] \"GET /index.php?%ad-d+allow_url_include=1 HTTP/1.1\" 404 123\n"+
			"203.0.113.88 - - [30/Dec/2026:12:00:03 +0000] \"GET /.git/config HTTP/1.1\" 404 123\n",
	), 0o600)

	st, _ := store.Open(filepath.Join(dir, "state.json"))
	al, _ := audit.Open(filepath.Join(dir, "audit.jsonl"))
	defer al.Close()
	mock := firewall.NewMockDriver()
	p := policy.DefaultPolicy()
	p.DryRun = false

	d, err := NewDaemon(&policy.EffectivePolicy{Policy: p}, mock, st, al)
	if err != nil {
		t.Fatal(err)
	}
	// Register zero-config Docker subnet -> container IP MUST be protected!
	d.ProtectDocker(docker.Info{
		Detected: true,
		Bridges:  []string{"docker0"},
		Subnets:  []netip.Prefix{netip.MustParsePrefix("10.200.0.0/24")},
	})
	if ok, _ := d.guard.IsProtectedAddr(netip.MustParseAddr("10.200.0.5")); !ok {
		t.Fatalf("expected Docker container IP 10.200.0.5 protected by WhitelistGuard")
	}

	d.AttachSources([]LogSourceSpec{{Service: "httpd", Path: logPath}}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_ = d.Start(ctx)
	defer d.Stop()

	_ = d.PollSourcesOnce(time.Now().UTC())
	_ = d.Flush(ctx)

	active, _ := mock.ListActive(ctx)
	if len(active) != 1 || active[0].Target != netip.MustParsePrefix("203.0.113.88/32") {
		t.Fatalf("expected CVE/.env exploit probes to ban 203.0.113.88/32, got %+v", active)
	}
}
