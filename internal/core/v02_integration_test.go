package core

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/openserverfirewall/osfw/internal/audit"
	"github.com/openserverfirewall/osfw/internal/docker"
	"github.com/openserverfirewall/osfw/internal/firewall"
	"github.com/openserverfirewall/osfw/internal/inventory"
	"github.com/openserverfirewall/osfw/internal/ipc"
	"github.com/openserverfirewall/osfw/internal/policy"
	"github.com/openserverfirewall/osfw/internal/store"
	"github.com/openserverfirewall/osfw/pkg/protocol"
)

func TestV02DockerWhitelistAndAdvisoryVirtualPatch(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "access.log")
	_ = os.WriteFile(logPath, []byte(
		"203.0.113.88 - - [30/Dec/2026:12:00:01 +0000] \"GET /.env HTTP/1.1\" 404 123\n"+
			"203.0.113.88 - - [30/Dec/2026:12:00:02 +0000] \"GET /index.php?%add+allow_url_include%3d1 HTTP/1.1\" 404 123\n"+
			// Benign WordPress XML-RPC 200 OK requests must NOT trigger a ban on 198.51.100.77.
			"198.51.100.77 - - [30/Dec/2026:12:00:03 +0000] \"POST /xmlrpc.php HTTP/1.1\" 200 10\n"+
			"198.51.100.77 - - [30/Dec/2026:12:00:04 +0000] \"POST /xmlrpc.php HTTP/1.1\" 200 10\n"+
			"198.51.100.77 - - [30/Dec/2026:12:00:05 +0000] \"POST /xmlrpc.php HTTP/1.1\" 200 10\n"+
			"198.51.100.77 - - [30/Dec/2026:12:00:06 +0000] \"POST /xmlrpc.php HTTP/1.1\" 200 10\n",
	), 0o600)
	sshPath := filepath.Join(dir, "auth.log")
	_ = os.WriteFile(sshPath, []byte(
		"Dec 30 12:00:01 host sshd[123]: Failed password for invalid user /.env from 198.51.100.55 port 22 ssh2\n",
	), 0o600)
	jsonPath := filepath.Join(dir, "json.log")
	_ = os.WriteFile(jsonPath, []byte(
		`{"remote_addr":"10.0.0.5","x_forwarded_for":"203.0.113.42","uri":"/.env.local","status":404}`+"\n"+
			`{"remote_addr":"10.0.0.5","x_forwarded_for":"203.0.113.42","uri":"/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php","status":404}`+"\n",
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
	// Verify PolicyRenderer is invoked on Start with Docker info.
	renderCalls := 0
	var gotDocker docker.Info
	d.SetPolicyRenderer(func(_ policy.Policy, _ []netip.Prefix, _ []protocol.BanRequest, di docker.Info) ([]byte, error) {
		renderCalls++
		gotDocker = di
		return []byte("# mock nft ruleset\n"), nil
	})
	d.ProtectDocker(docker.Info{
		Detected: true,
		Bridges:  []string{"docker0"},
		Subnets:  []netip.Prefix{netip.MustParsePrefix("10.200.0.0/24")},
	})
	if ok, _ := d.guard.IsProtectedAddr(netip.MustParseAddr("10.200.0.5")); !ok {
		t.Fatalf("expected Docker container IP 10.200.0.5 protected by WhitelistGuard")
	}
	// EoL PHP 7.4 enables 1.25x virtual-patch multiplier: 2 probes (25*1.25=31 + 35*1.25=44 = 75 >= 70) ban!
	d.SetInventory([]inventory.Component{
		{Name: "php", Version: inventory.ParseSemver("7.4.33"), Binary: "/usr/local/php74/bin/php"},
	})

	d.AttachSources([]LogSourceSpec{
		{Service: "httpd", Path: logPath},
		{Service: "sshd", Path: sshPath},
		{Service: "json_ja4", Path: jsonPath},
	}, []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := d.Start(ctx); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	defer d.Stop()
	if renderCalls != 1 || !gotDocker.Detected {
		t.Fatalf("expected PolicyRenderer called on Start with Docker info, calls=%d got=%+v", renderCalls, gotDocker)
	}
	if err := d.Reload(&policy.EffectivePolicy{Policy: p}); err != nil {
		t.Fatalf("Reload failed: %v", err)
	}
	if renderCalls != 2 {
		t.Fatalf("expected PolicyRenderer called on Reload, calls=%d", renderCalls)
	}

	_ = d.PollSourcesOnce(time.Now().UTC())
	_ = d.Flush(ctx)

	active, _ := mock.ListActive(ctx)
	banned := make(map[netip.Prefix]bool)
	for _, b := range active {
		banned[b.Target] = true
	}
	if !banned[netip.MustParsePrefix("203.0.113.88/32")] {
		t.Fatalf("expected 203.0.113.88/32 banned via EoL-tightened 2-probe CVE/.env score, got %+v", active)
	}
	if !banned[netip.MustParsePrefix("203.0.113.42/32")] {
		t.Fatalf("expected real client 203.0.113.42/32 behind trusted proxy banned on JSON advisory logs, got %+v", active)
	}
	if banned[netip.MustParsePrefix("198.51.100.77/32")] {
		t.Fatalf("legitimate HTTP 200 WP-XMLRPC caller must NOT be banned, got %+v", active)
	}
	if banned[netip.MustParsePrefix("198.51.100.55/32")] {
		t.Fatalf("sshd line with /.env username must NOT trigger httpd advisory ban, got %+v", active)
	}
	// Verify Handle("status") works cleanly under lock with Docker/inventory populated.
	resp := d.Handle(ctx, ipc.Request{ID: "t", Op: "status"})
	if !resp.OK {
		t.Fatalf("status failed: %+v", resp)
	}
}
