package incident

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestCollectBuildsManifestedBundle(t *testing.T) {
	dir := t.TempDir()
	auditFile := filepath.Join(dir, "audit.jsonl")
	if err := os.WriteFile(auditFile, []byte("{\"seq\":1}\n{\"seq\":2}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "bundle.tar.gz")
	sum, err := Collect(context.Background(), Options{
		OutputPath: out,
		AuditPath:  auditFile,
		TailLines:  10,
		Version:    "1.2.5",
	})
	if err != nil {
		t.Fatal(err)
	}
	if sum.AuditTailLines != 2 || len(sum.BundleSHA256) != 64 {
		t.Fatalf("unexpected summary: %+v", sum)
	}

	f, err := os.Open(out)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	defer gr.Close()
	tr := tar.NewReader(gr)
	seen := map[string]bool{}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		seen[hdr.Name] = true
	}
	for _, want := range []string{"summary.json", "outbound.json", "persist.json", "exposed_ports.json", "container_audit.json", "audit_tail.jsonl", "SHA256SUMS"} {
		if !seen[want] {
			t.Fatalf("missing %q in bundle %+v", want, seen)
		}
	}
}
