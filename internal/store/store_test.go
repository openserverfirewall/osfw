package store

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/openserverfirewall/osfw/pkg/protocol"
)

func TestStorePersistReopenAndDeepCopy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s, err := Open(path)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}

	seenAt := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	deadline := seenAt.Add(60 * time.Second)
	err = s.Update(func(st *State) error {
		st.Updater.CurrentBinarySeq = 41
		st.Updater.FirstSeen["v1.2.0"] = seenAt
		st.PendingConfirm = &PendingConfirm{
			ID:           "cfg-1",
			Deadline:     deadline,
			SnapshotPath: "/var/lib/nlkfw/snap.json",
			Reason:       "port change",
		}
		st.DynamicBans = []protocol.BanRequest{
			{Target: netip.MustParsePrefix("203.0.113.9/32"), Direction: protocol.DirectionBoth, Reason: "ssh"},
		}
		return nil
	})
	if err != nil {
		t.Fatalf("Update failed: %v", err)
	}

	// Mutating returned copy must not affect internal store state.
	cp := s.Get()
	cp.Updater.CurrentBinarySeq = 999
	cp.Updater.FirstSeen["v1.2.0"] = time.Unix(0, 0)
	cp.PendingConfirm.ID = "mutated"
	cp.DynamicBans[0].Reason = "mutated"

	got := s.Get()
	if got.Updater.CurrentBinarySeq != 41 || got.PendingConfirm.ID != "cfg-1" || got.DynamicBans[0].Reason != "ssh" {
		t.Fatalf("Get() did not return a deep copy: %+v", got)
	}

	// Reopen from disk.
	s2, err := Open(path)
	if err != nil {
		t.Fatalf("Reopen failed: %v", err)
	}
	got2 := s2.Get()
	if got2.Updater.CurrentBinarySeq != 41 {
		t.Fatalf("expected seq 41, got %d", got2.Updater.CurrentBinarySeq)
	}
	if !got2.Updater.FirstSeen["v1.2.0"].Equal(seenAt) {
		t.Fatalf("expected FirstSeen %v, got %v", seenAt, got2.Updater.FirstSeen["v1.2.0"])
	}
	if got2.PendingConfirm == nil || !got2.PendingConfirm.Deadline.Equal(deadline) {
		t.Fatalf("unexpected PendingConfirm: %+v", got2.PendingConfirm)
	}
	if len(got2.DynamicBans) != 1 {
		t.Fatalf("expected 1 dynamic ban, got %d", len(got2.DynamicBans))
	}
}

func TestStoreRollbackOnUpdateErrorAndCorruptFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s, err := Open(path)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	_ = s.Update(func(st *State) error {
		st.Updater.CurrentBinarySeq = 5
		return nil
	})
	errBoom := errors.New("boom")
	if err := s.Update(func(st *State) error {
		st.Updater.CurrentBinarySeq = 99
		return errBoom
	}); !errors.Is(err, errBoom) {
		t.Fatalf("expected errBoom, got %v", err)
	}
	if s.Get().Updater.CurrentBinarySeq != 5 {
		t.Fatalf("expected failed update to leave seq=5, got %d", s.Get().Updater.CurrentBinarySeq)
	}

	corrupt := filepath.Join(t.TempDir(), "corrupt.json")
	_ = os.WriteFile(corrupt, []byte("{not-json"), 0o600)
	if _, err := Open(corrupt); err == nil {
		t.Fatalf("expected error on corrupt state JSON")
	}
}
