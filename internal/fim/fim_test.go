package fim

import (
	"os"
	"path/filepath"
	"testing"
)

func TestBaselineAndVerifyDetectsDrift(t *testing.T) {
	dir := t.TempDir()
	f1 := filepath.Join(dir, "config.yaml")
	f2 := filepath.Join(dir, "remove.txt")
	if err := os.WriteFile(f1, []byte("mode: safe\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f2, []byte("keep\n"), 0600); err != nil {
		t.Fatal(err)
	}

	base, _, err := BuildBaseline([]string{dir}, 0)
	if err != nil {
		t.Fatal(err)
	}
	basePath := filepath.Join(t.TempDir(), "fim.json")
	if err := SaveBaseline(basePath, base); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadBaseline(basePath)
	if err != nil {
		t.Fatal(err)
	}

	rep0, err := Verify(loaded, 0)
	if err != nil || !rep0.OK || len(rep0.Changes) != 0 {
		t.Fatalf("expected clean report, got %+v err=%v", rep0, err)
	}

	if err := os.WriteFile(f1, []byte("mode: tampered\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(f2); err != nil {
		t.Fatal(err)
	}
	f3 := filepath.Join(dir, "drop.sh")
	if err := os.WriteFile(f3, []byte("#!/bin/sh\n"), 0600); err != nil {
		t.Fatal(err)
	}

	rep1, err := Verify(loaded, 0)
	if err != nil {
		t.Fatal(err)
	}
	if rep1.OK || len(rep1.Changes) != 3 {
		t.Fatalf("expected 3 drift findings, got %+v", rep1.Changes)
	}
	seen := map[string]bool{}
	for _, c := range rep1.Changes {
		seen[c.Kind] = true
	}
	for _, want := range []string{"added", "modified", "removed"} {
		if !seen[want] {
			t.Fatalf("missing change kind %q in %+v", want, rep1.Changes)
		}
	}
}
