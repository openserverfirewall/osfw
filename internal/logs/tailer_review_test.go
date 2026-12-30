package logs

import (
	"os"
	"path/filepath"
	"testing"
)

func TestTailerSmallGrowingFileDoesNotDuplicate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "small.log")
	tl := NewTailer(path, 256)
	_ = os.WriteFile(path, []byte("short1\n"), 0o600)
	l1, err := tl.Poll()
	if err != nil || len(l1) != 1 || l1[0] != "short1" {
		t.Fatalf("poll 1 failed: %v %v", l1, err)
	}
	f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	_, _ = f.WriteString("short2\n")
	_ = f.Close()

	l2, err := tl.Poll()
	if err != nil || len(l2) != 1 || l2[0] != "short2" {
		t.Fatalf("I4: small growing file falsely rotated/duplicated! got %v %v", l2, err)
	}
}
