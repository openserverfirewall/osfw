package core

import (
	"path/filepath"
	"net/netip"
	"testing"

	"github.com/openserverfirewall/osfw/internal/audit"
	"github.com/openserverfirewall/osfw/internal/firewall"
	"github.com/openserverfirewall/osfw/internal/policy"
	"github.com/openserverfirewall/osfw/internal/store"
)

func TestDaemonReloadUpdatesDryRunAndWhitelist(t *testing.T) {
	dir := t.TempDir()
	st, _ := store.Open(filepath.Join(dir, "state.json"))
	al, _ := audit.Open(filepath.Join(dir, "audit.jsonl"))
	defer al.Close()
	p := policy.DefaultPolicy()
	p.DryRun = true
	d, err := NewDaemon(&policy.EffectivePolicy{Policy: p}, firewall.NewMockDriver(), st, al)
	if err != nil {
		t.Fatal(err)
	}

	next := policy.DefaultPolicy()
	next.DryRun = false
	next.Whitelist.StaticIPs = []string{"198.51.100.77"}
	if err := d.Reload(&policy.EffectivePolicy{Policy: next}); err != nil {
		t.Fatalf("Reload failed: %v", err)
	}
	if d.eff.Policy.DryRun {
		t.Fatalf("expected reloaded DryRun=false")
	}
	if ok, _ := d.guard.IsProtectedAddr(netip.MustParseAddr("198.51.100.77")); !ok {
		t.Fatalf("expected newly whitelisted IP protected after Reload")
	}
}
