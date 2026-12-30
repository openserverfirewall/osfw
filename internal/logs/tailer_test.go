package logs

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTailerMissingCopytruncateRotateAndClamp(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "app.log")
	tl := NewTailer(path, 128)

	// Missing file returns nil, nil
	if lines, err := tl.Poll(); err != nil || len(lines) != 0 {
		t.Fatalf("expected (nil, nil) for missing file, got (%v, %v)", lines, err)
	}

	_ = os.WriteFile(path, []byte("line1\nline2\n"), 0o600)
	lines, err := tl.Poll()
	if err != nil || len(lines) != 2 || lines[0] != "line1" || lines[1] != "line2" {
		t.Fatalf("expected [line1 line2], got (%v, %v)", lines, err)
	}

	// Copytruncate: file shrinks to smaller size with brand-new line
	_ = os.WriteFile(path, []byte("new1\n"), 0o600)
	lines, err = tl.Poll()
	if err != nil || len(lines) != 1 || lines[0] != "new1" {
		t.Fatalf("expected copytruncate to yield [new1], got (%v, %v)", lines, err)
	}

	// Rename rotation: move old away, write fresh file
	_ = os.Rename(path, path+".1")
	_ = os.WriteFile(path, []byte("rot1\nrot2\n"), 0o600)
	lines, err = tl.Poll()
	if err != nil || len(lines) != 2 || lines[0] != "rot1" {
		t.Fatalf("expected rotation to yield [rot1 rot2], got (%v, %v)", lines, err)
	}

	// Oversized line clamped safely to maxLineBytes
	big := strings.Repeat("A", 512) + "\n"
	_ = os.WriteFile(path, []byte(big), 0o600)
	lines, err = tl.Poll()
	if err != nil || len(lines) != 1 || len(lines[0]) > 128 {
		t.Fatalf("expected oversized line clamped <= 128 bytes, got len=%d err=%v", len(lines[0]), err)
	}
}
