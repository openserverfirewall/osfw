package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/openserverfirewall/osfw/pkg/protocol"
)

const CurrentSchema = "nlkfw.state.v1"

// UpdaterMeta stores client-persisted supply-chain state (never blindly trusting manifest dates).
type UpdaterMeta struct {
	CurrentBinarySeq   uint64               `json:"current_binary_seq"`
	CurrentRootVersion uint64               `json:"current_root_version"`
	FeedVersions       map[string]uint64    `json:"feed_versions,omitempty"`
	FirstSeen          map[string]time.Time `json:"first_seen,omitempty"`
	StagedBinarySeq    uint64               `json:"staged_binary_seq,omitempty"`
	StagedVersion      string               `json:"staged_version,omitempty"`
	StagedPath         string               `json:"staged_path,omitempty"`
}

// PendingConfirm persists an active dead-man's switch deadline across daemon restarts.
type PendingConfirm struct {
	ID           string    `json:"id"`
	Deadline     time.Time `json:"deadline"`
	SnapshotPath string    `json:"snapshot_path"`
	Reason       string    `json:"reason"`
}

// State is the full checkpointed daemon state.
type State struct {
	Schema         string                `json:"schema"`
	UpdatedAt      time.Time             `json:"updated_at"`
	Updater        UpdaterMeta           `json:"updater"`
	PendingConfirm *PendingConfirm       `json:"pending_confirm,omitempty"`
	DynamicBans    []protocol.BanRequest `json:"dynamic_bans,omitempty"`
}

func (s State) clone() State {
	cp := s
	if s.Updater.FeedVersions != nil {
		cp.Updater.FeedVersions = make(map[string]uint64, len(s.Updater.FeedVersions))
		for k, v := range s.Updater.FeedVersions {
			cp.Updater.FeedVersions[k] = v
		}
	} else {
		cp.Updater.FeedVersions = make(map[string]uint64)
	}
	if s.Updater.FirstSeen != nil {
		cp.Updater.FirstSeen = make(map[string]time.Time, len(s.Updater.FirstSeen))
		for k, v := range s.Updater.FirstSeen {
			cp.Updater.FirstSeen[k] = v
		}
	} else {
		cp.Updater.FirstSeen = make(map[string]time.Time)
	}
	if s.PendingConfirm != nil {
		pc := *s.PendingConfirm
		cp.PendingConfirm = &pc
	}
	if s.DynamicBans != nil {
		cp.DynamicBans = make([]protocol.BanRequest, len(s.DynamicBans))
		copy(cp.DynamicBans, s.DynamicBans)
	}
	return cp
}

// Store persists State atomically via write-temp-fsync-rename.
type Store struct {
	mu    sync.Mutex
	path  string
	state State
}

// Open loads an existing state file or initializes a clean empty State if missing.
func Open(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create store dir: %w", err)
	}
	s := &Store{
		path: path,
		state: State{
			Schema: CurrentSchema,
			Updater: UpdaterMeta{
				FeedVersions: make(map[string]uint64),
				FirstSeen:    make(map[string]time.Time),
			},
		},
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return s, nil
		}
		return nil, fmt.Errorf("read store file: %w", err)
	}
	if len(raw) == 0 {
		return nil, errors.New("state file is empty/corrupt")
	}

	var loaded State
	if err := json.Unmarshal(raw, &loaded); err != nil {
		return nil, fmt.Errorf("parse state file: %w", err)
	}
	if loaded.Schema == "" {
		return nil, errors.New("state file missing schema")
	}
	if loaded.Updater.FeedVersions == nil {
		loaded.Updater.FeedVersions = make(map[string]uint64)
	}
	if loaded.Updater.FirstSeen == nil {
		loaded.Updater.FirstSeen = make(map[string]time.Time)
	}
	s.state = loaded
	return s, nil
}

// Get returns a deep copy of the current State.
func (s *Store) Get() State {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state.clone()
}

// Update atomically applies fn to a copy of State and persists it only if fn returns nil.
func (s *Store) Update(fn func(*State) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	next := s.state.clone()
	if err := fn(&next); err != nil {
		return err
	}
	next.Schema = CurrentSchema
	next.UpdatedAt = time.Now().UTC()

	raw, err := json.MarshalIndent(next, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal state: %w", err)
	}

	dir := filepath.Dir(s.path)
	tmp, err := os.CreateTemp(dir, ".nlkfw-state-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp state file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp state file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp state file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp state file: %w", err)
	}
	if err := os.Rename(tmpPath, s.path); err != nil {
		return fmt.Errorf("rename state file: %w", err)
	}
	cleanup = false
	s.state = next
	return nil
}
