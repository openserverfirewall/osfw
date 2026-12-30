package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func TestExecuteSwapSuccessAndRollback(t *testing.T) {
	t.Run("successful swap moves old to prev", func(t *testing.T) {
		dir := t.TempDir()
		live := filepath.Join(dir, "nlkfw.exe")
		staged := filepath.Join(dir, "nlkfw.new")
		oldBytes := []byte("old-binary-v1")
		newBytes := []byte("new-binary-v2")
		_ = os.WriteFile(live, oldBytes, 0o755)
		_ = os.WriteFile(staged, newBytes, 0o755)

		err := executeSwap(swapOptions{
			LivePath:       live,
			StagedPath:     staged,
			ExpectedSHA256: sha256Hex(newBytes),
			HealthCheck:    func() error { return nil },
		})
		if err != nil {
			t.Fatalf("executeSwap failed: %v", err)
		}
		gotLive, _ := os.ReadFile(live)
		gotPrev, _ := os.ReadFile(live + ".prev")
		if string(gotLive) != string(newBytes) {
			t.Fatalf("expected new binary at live path, got %q", gotLive)
		}
		if string(gotPrev) != string(oldBytes) {
			t.Fatalf("expected old binary at .prev, got %q", gotPrev)
		}
	})

	t.Run("failed health check rolls back automatically", func(t *testing.T) {
		dir := t.TempDir()
		live := filepath.Join(dir, "nlkfw.exe")
		staged := filepath.Join(dir, "nlkfw.new")
		oldBytes := []byte("old-binary-v1")
		newBytes := []byte("broken-binary-v2")
		_ = os.WriteFile(live, oldBytes, 0o755)
		_ = os.WriteFile(staged, newBytes, 0o755)

		err := executeSwap(swapOptions{
			LivePath:       live,
			StagedPath:     staged,
			ExpectedSHA256: sha256Hex(newBytes),
			HealthCheck:    func() error { return errors.New("crash on boot") },
		})
		if err == nil {
			t.Fatalf("expected error on failed health check")
		}
		gotLive, _ := os.ReadFile(live)
		if string(gotLive) != string(oldBytes) {
			t.Fatalf("expected rollback to old binary, got %q", gotLive)
		}
	})

	t.Run("mismatched sha256 aborts before touching live binary", func(t *testing.T) {
		dir := t.TempDir()
		live := filepath.Join(dir, "nlkfw.exe")
		staged := filepath.Join(dir, "nlkfw.new")
		oldBytes := []byte("old-binary-v1")
		_ = os.WriteFile(live, oldBytes, 0o755)
		_ = os.WriteFile(staged, []byte("evil-binary"), 0o755)

		err := executeSwap(swapOptions{
			LivePath:       live,
			StagedPath:     staged,
			ExpectedSHA256: "0000000000000000000000000000000000000000000000000000000000000000",
			HealthCheck:    func() error { return nil },
		})
		if err == nil {
			t.Fatalf("expected sha256 mismatch error")
		}
		gotLive, _ := os.ReadFile(live)
		if string(gotLive) != string(oldBytes) {
			t.Fatalf("live binary must remain untouched on hash mismatch")
		}
	})
}
