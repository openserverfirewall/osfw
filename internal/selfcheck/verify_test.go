package selfcheck

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/openserverfirewall/osfw/internal/audit"
)

func TestVerifyAuditChainAndTempBinaryCheck(t *testing.T) {
	dir := t.TempDir()
	auditPath := filepath.Join(dir, "audit.jsonl")
	al, err := audit.Open(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = al.Append("ban", "apply", "daemon", "203.0.113.5/32", nil)
	_ = al.Close()

	rep := Verify(Options{
		ExecutablePath: "/tmp/osfw",
		AuditPath:      auditPath,
	})
	if rep.OK || rep.Failed != 1 {
		t.Fatalf("expected temp binary flagged as fail while valid audit passes, got %+v", rep)
	}

	// Tamper audit log -> must fail!
	_ = os.WriteFile(auditPath, []byte("{\"seq\":1,\"tampered\":true}\n"), 0o600)
	rep2 := Verify(Options{
		ExecutablePath: "/usr/local/bin/osfw",
		AuditPath:      auditPath,
	})
	if rep2.OK || rep2.Failed != 1 {
		t.Fatalf("expected tampered audit chain flagged as fail, got %+v", rep2)
	}
}
