package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuditLogAppendReopenVerify(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "audit.jsonl")

	l, err := Open(path)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	for i := 0; i < 3; i++ {
		if _, err := l.Append("ban", "add", "correlate", "203.0.113.5/32", map[string]any{"idx": i}); err != nil {
			t.Fatalf("Append %d failed: %v", i, err)
		}
	}
	if err := l.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}

	// Reopen and append 4th entry
	l2, err := Open(path)
	if err != nil {
		t.Fatalf("Reopen failed: %v", err)
	}
	e4, err := l2.Append("update", "stage", "updater", "v1.2.0", map[string]any{"seq": 42})
	if err != nil {
		t.Fatalf("Append 4 failed: %v", err)
	}
	if e4.Seq != 4 {
		t.Fatalf("expected Seq 4, got %d", e4.Seq)
	}
	if err := l2.Close(); err != nil {
		t.Fatalf("Close 2 failed: %v", err)
	}

	count, err := Verify(path)
	if err != nil || count != 4 {
		t.Fatalf("Verify expected (4, nil), got (%d, %v)", count, err)
	}
}

func TestAuditLogDetectsTamperingAndDeletion(t *testing.T) {
	t.Run("modified byte in line 2", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "audit.jsonl")
		l, _ := Open(path)
		_, _ = l.Append("ban", "add", "cli", "203.0.113.1/32", nil)
		_, _ = l.Append("ban", "add", "cli", "203.0.113.2/32", nil)
		_, _ = l.Append("ban", "add", "cli", "203.0.113.3/32", nil)
		_ = l.Close()

		data, _ := os.ReadFile(path)
		lines := strings.Split(strings.TrimSpace(string(data)), "\n")
		lines[1] = strings.Replace(lines[1], "203.0.113.2", "203.0.113.9", 1)
		_ = os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600)

		if _, err := Verify(path); err == nil || !strings.Contains(err.Error(), "line 2") {
			t.Fatalf("expected error mentioning line 2, got %v", err)
		}
	})

	t.Run("deleted line 2", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "audit.jsonl")
		l, _ := Open(path)
		_, _ = l.Append("ban", "add", "cli", "203.0.113.1/32", nil)
		_, _ = l.Append("ban", "add", "cli", "203.0.113.2/32", nil)
		_, _ = l.Append("ban", "add", "cli", "203.0.113.3/32", nil)
		_ = l.Close()

		data, _ := os.ReadFile(path)
		lines := strings.Split(strings.TrimSpace(string(data)), "\n")
		rebuilt := []string{lines[0], lines[2]}
		_ = os.WriteFile(path, []byte(strings.Join(rebuilt, "\n")+"\n"), 0o600)

		if _, err := Verify(path); err == nil {
			t.Fatalf("expected Verify to detect deleted line")
		}
	})

	t.Run("missing file returns error", func(t *testing.T) {
		if _, err := Verify(filepath.Join(t.TempDir(), "missing.jsonl")); err == nil {
			t.Fatalf("expected error for missing file")
		}
	})
}
