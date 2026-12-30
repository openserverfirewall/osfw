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
	"github.com/openserverfirewall/osfw/internal/ipc"
	"github.com/openserverfirewall/osfw/internal/policy"
	"github.com/openserverfirewall/osfw/internal/store"
	"github.com/openserverfirewall/osfw/pkg/protocol"
)

func TestDaemonDeadMansSwitchRecoveryAfterRestart(t *testing.T) {
	dir := t.TempDir()
	stPath := filepath.Join(dir, "state.json")
	alPath := filepath.Join(dir, "audit.jsonl")
	snapPath := filepath.Join(dir, "snap.nft")
	snapBytes := []byte("table inet nlkfw { # prev }\n")
	_ = os.WriteFile(snapPath, snapBytes, 0o600)

	st, _ := store.Open(stPath)
	_ = st.Update(func(s *store.State) error {
		s.PendingConfirm = &store.PendingConfirm{
			ID:           "chg-1",
			Deadline:     time.Now().UTC().Add(-10 * time.Second), // overdue!
			SnapshotPath: snapPath,
			Reason:       "remote port change",
		}
		return nil
	})
	al, _ := audit.Open(alPath)
	defer al.Close()

	mock := firewall.NewMockDriver()
	p := policy.DefaultPolicy()
	p.DryRun = false
	d, err := NewDaemon(&policy.EffectivePolicy{Policy: p}, mock, st, al)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := d.Start(ctx); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	defer d.Stop()

	if string(mock.LastPolicy) != string(snapBytes) {
		t.Fatalf("expected overdue dead-man's switch rollback to restore snapshot, got %q", mock.LastPolicy)
	}
	if st.Get().PendingConfirm != nil {
		t.Fatalf("expected PendingConfirm cleared after rollback")
	}
}

func TestDaemonIPCHandleEventsProtectionAndDryRun(t *testing.T) {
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
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_ = d.Start(ctx)
	defer d.Stop()

	// Protected IP ban via IPC MUST fail with 0 driver calls.
	resp := d.Handle(ctx, ipc.Request{
		ID:  "1",
		Op:  "apply_ban",
		Ban: &protocol.BanRequest{Target: netip.MustParsePrefix("127.0.0.1/32"), Reason: "oops"},
	})
	if resp.OK || mock.ApplyCalls != 0 {
		t.Fatalf("expected protected IP refused with 0 calls, got resp=%+v calls=%d", resp, mock.ApplyCalls)
	}

	// Cross-layer correlated events trigger real ban on unprotected attacker.
	atk := netip.MustParseAddr("203.0.113.42")
	d.Handle(ctx, ipc.Request{ID: "2", Op: "submit_event", Event: &protocol.SecurityEvent{SourceIP: atk, Service: "sshd", Severity: 30}})
	d.Handle(ctx, ipc.Request{ID: "3", Op: "submit_event", Event: &protocol.SecurityEvent{SourceIP: atk, Service: "httpd", Severity: 30}})
	time.Sleep(80 * time.Millisecond)
	_ = d.Flush(ctx)

	active, _ := mock.ListActive(ctx)
	if len(active) != 1 || active[0].Target != netip.MustParsePrefix("203.0.113.42/32") {
		t.Fatalf("expected correlated ban in MockDriver, got %+v", active)
	}

	// Confirm cancels pending confirm cleanly.
	_ = st.Update(func(s *store.State) error {
		s.PendingConfirm = &store.PendingConfirm{ID: "ok-1", Deadline: time.Now().Add(time.Minute)}
		return nil
	})
	cResp := d.Handle(ctx, ipc.Request{ID: "4", Op: "confirm_policy", Target: "ok-1"})
	if !cResp.OK || st.Get().PendingConfirm != nil {
		t.Fatalf("expected confirm_policy to clear PendingConfirm, got %+v", cResp)
	}
}
