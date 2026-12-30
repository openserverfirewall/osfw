package core

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/openserverfirewall/osfw/internal/audit"
	"github.com/openserverfirewall/osfw/internal/firewall"
	"github.com/openserverfirewall/osfw/internal/policy"
	"github.com/openserverfirewall/osfw/internal/store"
)

func TestDaemonAttachSourcesEndToEnd(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "auth.log")
	_ = os.WriteFile(logPath, []byte(
		"Dec 30 12:00:01 host sshd[10]: Failed password for root from 203.0.113.77 port 50001 ssh2\n"+
			"Dec 30 12:00:02 host sshd[11]: Failed password for root from 203.0.113.77 port 50002 ssh2\n"+
			"Dec 30 12:00:03 host sshd[12]: Failed password for root from 203.0.113.77 port 50003 ssh2\n"+
			"Dec 30 12:00:04 host sshd[13]: Failed password for root from 203.0.113.77 port 50004 ssh2\n",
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
	d.AttachSources([]LogSourceSpec{{Service: "sshd", Path: logPath}}, nil)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_ = d.Start(ctx)
	defer d.Stop()

	if err := d.PollSourcesOnce(time.Now().UTC()); err != nil {
		t.Fatalf("PollSourcesOnce failed: %v", err)
	}
	if err := d.Flush(ctx); err != nil {
		t.Fatal(err)
	}

	active, _ := mock.ListActive(ctx)
	if len(active) != 1 || active[0].Target != netip.MustParsePrefix("203.0.113.77/32") {
		t.Fatalf("expected tailed SSH brute-force to ban 203.0.113.77/32, got %+v", active)
	}
	if active[0].Duration <= 0 {
		t.Fatalf("C4: expected temp_ban (Duration > 0) on first brute-force overflow, NOT perm_ban! got %+v", active[0])
	}
}
