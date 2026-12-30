package fim

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"time"
)

const DefaultMaxFileBytes int64 = 16 << 20 // 16 MiB

// Entry represents a single tracked file in a FIM baseline.
type Entry struct {
	Path    string `json:"path"`
	SHA256  string `json:"sha256"`
	Size    int64  `json:"size"`
	Mode    uint32 `json:"mode"`
	SetID   bool   `json:"setid,omitempty"`
}

// Baseline holds a timestamped SHA-256 baseline snapshot.
type Baseline struct {
	Schema    string           `json:"schema"`
	CreatedAt time.Time        `json:"created_at"`
	Roots     []string         `json:"roots"`
	Files     map[string]Entry `json:"files"`
}

// Change reports one drift item compared against a baseline.
type Change struct {
	Kind     string `json:"kind"` // added | modified | removed | mode_changed
	Severity string `json:"severity"`
	Path     string `json:"path"`
	Detail   string `json:"detail"`
}

// Report summarizes FIM verification results.
type Report struct {
	OK        bool      `json:"ok"`
	CheckedAt time.Time `json:"checked_at"`
	Baseline  int       `json:"baseline_files"`
	Current   int       `json:"current_files"`
	Skipped   int       `json:"skipped_files"`
	Changes   []Change  `json:"changes"`
}

func hashFile(path string, maxBytes int64) (Entry, bool, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return Entry{}, false, err
	}
	if !info.Mode().IsRegular() {
		return Entry{}, true, nil // skip symlinks, sockets, devices, dirs
	}
	if maxBytes > 0 && info.Size() > maxBytes {
		return Entry{}, true, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return Entry{}, false, err
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, maxBytes+1)); err != nil {
		return Entry{}, false, err
	}
	m := info.Mode()
	setID := m&fs.ModeSetuid != 0 || m&fs.ModeSetgid != 0
	return Entry{
		Path:   filepath.Clean(path),
		SHA256: hex.EncodeToString(h.Sum(nil)),
		Size:   info.Size(),
		Mode:   uint32(m.Perm()),
		SetID:  setID,
	}, false, nil
}

// BuildBaseline walks roots (without following symlinks) and records SHA-256 digests.
func BuildBaseline(roots []string, maxBytes int64) (*Baseline, int, error) {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxFileBytes
	}
	b := &Baseline{
		Schema:    "osfw.fim.v1",
		CreatedAt: time.Now().UTC(),
		Roots:     append([]string(nil), roots...),
		Files:     make(map[string]Entry),
	}
	skipped := 0
	for _, root := range roots {
		clean := filepath.Clean(root)
		info, err := os.Lstat(clean)
		if err != nil {
			if os.IsNotExist(err) {
				skipped++
				continue
			}
			return nil, skipped, fmt.Errorf("stat %s: %w", clean, err)
		}
		if info.Mode().IsRegular() {
			e, skip, err := hashFile(clean, maxBytes)
			if err != nil {
				return nil, skipped, err
			}
			if skip {
				skipped++
			} else {
				b.Files[e.Path] = e
			}
			continue
		}
		if !info.IsDir() {
			skipped++
			continue
		}
		err = filepath.WalkDir(clean, func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				skipped++
				return nil
			}
			if d.Type()&fs.ModeSymlink != 0 {
				skipped++
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if d.IsDir() {
				return nil
			}
			e, skip, err := hashFile(p, maxBytes)
			if err != nil {
				skipped++
				return nil
			}
			if skip {
				skipped++
			} else {
				b.Files[e.Path] = e
			}
			return nil
		})
		if err != nil {
			return nil, skipped, err
		}
	}
	return b, skipped, nil
}

// SaveBaseline writes the baseline atomically with strict 0600 permissions.
func SaveBaseline(path string, b *Baseline) error {
	raw, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0750); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// LoadBaseline parses a previously saved FIM baseline JSON file.
func LoadBaseline(path string) (*Baseline, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var b Baseline
	if err := json.Unmarshal(raw, &b); err != nil {
		return nil, fmt.Errorf("parse baseline: %w", err)
	}
	if b.Files == nil {
		b.Files = make(map[string]Entry)
	}
	return &b, nil
}

// Verify compares current filesystem state under baseline.Roots against baseline.
func Verify(baseline *Baseline, maxBytes int64) (*Report, error) {
	if baseline == nil {
		return nil, fmt.Errorf("nil baseline")
	}
	cur, skipped, err := BuildBaseline(baseline.Roots, maxBytes)
	if err != nil {
		return nil, err
	}
	rep := &Report{
		OK:        true,
		CheckedAt: time.Now().UTC(),
		Baseline:  len(baseline.Files),
		Current:   len(cur.Files),
		Skipped:   skipped,
		Changes:   []Change{},
	}

	for path, oldE := range baseline.Files {
		newE, exists := cur.Files[path]
		if !exists {
			rep.Changes = append(rep.Changes, Change{
				Kind:     "removed",
				Severity: "medium",
				Path:     path,
				Detail:   "file removed since baseline",
			})
			continue
		}
		if oldE.SHA256 != newE.SHA256 {
			sev := "high"
			if newE.SetID && !oldE.SetID {
				sev = "critical"
			}
			rep.Changes = append(rep.Changes, Change{
				Kind:     "modified",
				Severity: sev,
				Path:     path,
				Detail:   fmt.Sprintf("sha256 changed %s -> %s", shortHex(oldE.SHA256), shortHex(newE.SHA256)),
			})
		} else if oldE.Mode != newE.Mode || oldE.SetID != newE.SetID {
			sev := "medium"
			if newE.SetID && !oldE.SetID {
				sev = "critical"
			}
			rep.Changes = append(rep.Changes, Change{
				Kind:     "mode_changed",
				Severity: sev,
				Path:     path,
				Detail:   fmt.Sprintf("mode changed %04o -> %04o (setid=%v)", oldE.Mode, newE.Mode, newE.SetID),
			})
		}
	}
	for path, newE := range cur.Files {
		if _, exists := baseline.Files[path]; !exists {
			sev := "medium"
			if newE.SetID {
				sev = "critical"
			}
			rep.Changes = append(rep.Changes, Change{
				Kind:     "added",
				Severity: sev,
				Path:     path,
				Detail:   fmt.Sprintf("new file (%d bytes, sha256=%s)", newE.Size, shortHex(newE.SHA256)),
			})
		}
	}

	sort.Slice(rep.Changes, func(i, j int) bool {
		if rep.Changes[i].Path != rep.Changes[j].Path {
			return rep.Changes[i].Path < rep.Changes[j].Path
		}
		return rep.Changes[i].Kind < rep.Changes[j].Kind
	})
	rep.OK = len(rep.Changes) == 0
	return rep, nil
}

func shortHex(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}
