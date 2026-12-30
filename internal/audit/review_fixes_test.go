package audit

import (
	"path/filepath"
	"testing"
)

func TestAuditLogLargeIntegerPrecision(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit-big.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	const big uint64 = (1 << 60) + 1234567
	if _, err := l.Append("update", "seq", "updater", "bin", map[string]any{"big_id": big}); err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	n, err := Verify(path)
	if err != nil || n != 1 {
		t.Fatalf("expected Verify to preserve >2^53 uint64 precision, got (%d, %v)", n, err)
	}
}
