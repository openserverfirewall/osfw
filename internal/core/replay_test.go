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

func TestReplayLogFileShadowMode(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "access.log")
	_ = os.WriteFile(logPath, []byte(
		"127.0.0.1 - - [30/Dec/2026:12:00:00 +0000] \"GET /.env HTTP/1.1\" 404 10\n"+
			"203.0.113.99 - - [30/Dec/2026:12:00:01 +0000] \"GET /.env HTTP/1.1\" 404 10\n"+
			"203.0.113.99 - - [30/Dec/2026:12:00:02 +0000] \"GET /index.php?%add+allow_url_include%3d1 HTTP/1.1\" 404 10\n"+
			"198.51.100.5 - - [30/Dec/2026:12:00:03 +0000] \"GET /about HTTP/1.1\" 200 100\n",
	), 0o600)

	p := policy.DefaultPolicy()
	inv := []inventory.Component{{Name: "php", Version: inventory.ParseSemver("7.4.33"), Binary: "/usr/bin/php7.4"}}
	rep, err := ReplayLogFile(logPath, "httpd", p, inv, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if rep.Protected != 1 {
		t.Fatalf("expected loopback 127.0.0.1 skipped as protected, got %+v", rep)
	}
	if len(rep.WouldBan) != 1 || rep.WouldBan[0].IP != netip.MustParseAddr("203.0.113.99") {
		t.Fatalf("expected 203.0.113.99 in WouldBan, got %+v", rep.WouldBan)
	}
}

func TestRefreshDockerAndExplainIP(t *testing.T) {
	dir := t.TempDir()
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
	renders := 0
	d.SetPolicyRenderer(func(_ policy.Policy, _ []netip.Prefix, _ []protocol.BanRequest, _ docker.Info) ([]byte, error) {
		renders++
		return []byte("# ok\n"), nil
	})
	step := 0
	d.SetDockerDetector(func() docker.Info {
		if step == 0 {
			return docker.Info{Detected: true, Bridges: []string{"docker0"}, Subnets: []netip.Prefix{netip.MustParsePrefix("172.17.0.0/16")}}
		}
		return docker.Info{Detected: true, Bridges: []string{"br-111122223333", "docker0"}, Subnets: []netip.Prefix{netip.MustParsePrefix("172.17.0.0/16"), netip.MustParsePrefix("172.25.0.0/16")}}
	})
	ctx := context.Background()
	changed, err := d.RefreshDocker(ctx)
	if err != nil || !changed || renders != 1 {
		t.Fatalf("expected initial Docker refresh change, changed=%v err=%v renders=%d", changed, err, renders)
	}
	// Unchanged poll must NOT re-render.
	changed, err = d.RefreshDocker(ctx)
	if err != nil || changed || renders != 1 {
		t.Fatalf("expected unchanged Docker refresh skipped, changed=%v err=%v renders=%d", changed, err, renders)
	}
	// New bridge created after startup triggers refresh + Guard update.
	step = 1
	changed, err = d.RefreshDocker(ctx)
	if err != nil || !changed || renders != 2 {
		t.Fatalf("expected new Docker bridge refresh, changed=%v err=%v renders=%d", changed, err, renders)
	}
	if ok, _ := d.guard.IsProtectedAddr(netip.MustParseAddr("172.25.0.10")); !ok {
		t.Fatalf("expected newly discovered Docker subnet protected")
	}

	// Verify explain_ip IPC op.
	exp := d.Handle(ctx, ipc.Request{ID: "e1", Op: "explain_ip", Target: "172.25.0.10"})
	if !exp.OK {
		t.Fatalf("explain_ip failed: %+v", exp)
	}
}
