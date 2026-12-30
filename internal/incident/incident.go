package incident

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/openserverfirewall/osfw/internal/containercheck"
	"github.com/openserverfirewall/osfw/internal/outbound"
	"github.com/openserverfirewall/osfw/internal/persist"
	"github.com/openserverfirewall/osfw/internal/tlscheck"
)

// Options controls incident evidence collection.
type Options struct {
	OutputPath string
	AuditPath  string
	TailLines  int
	Version    string
}

// Summary is written as summary.json inside the bundle and returned to the caller.
type Summary struct {
	CreatedAt       string `json:"created_at"`
	Hostname        string `json:"hostname"`
	GOOS            string `json:"goos"`
	GOARCH          string `json:"goarch"`
	Version         string `json:"version"`
	OutboundCount   int    `json:"outbound_findings"`
	PersistCount    int    `json:"persist_findings"`
	ExposedCount    int    `json:"exposed_ports"`
	ContainerCount  int    `json:"container_findings"`
	AuditTailLines  int    `json:"audit_tail_lines"`
	BundlePath      string `json:"bundle_path"`
	BundleSHA256    string `json:"bundle_sha256"`
}

func readTail(path string, maxLines int) []byte {
	if path == "" || maxLines <= 0 {
		return nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) > maxLines {
		lines = lines[len(lines)-maxLines:]
	}
	return []byte(strings.Join(lines, "\n") + "\n")
}

// Collect writes a read-only, SHA-256-manifested .tar.gz incident bundle with 0600 permissions.
func Collect(ctx context.Context, opts Options) (Summary, error) {
	if opts.OutputPath == "" {
		return Summary{}, fmt.Errorf("output path is required")
	}
	if opts.TailLines <= 0 {
		opts.TailLines = 500
	}
	host, _ := os.Hostname()
	outFinds := outbound.ScanLive()
	perFinds := persist.ScanLive()
	expPorts := tlscheck.ScanLiveExposedPorts()
	contFinds, _, _ := containercheck.ScanLive(ctx)
	auditTail := readTail(opts.AuditPath, opts.TailLines)
	tailCount := 0
	if len(auditTail) > 0 {
		tailCount = len(strings.Split(strings.TrimSpace(string(auditTail)), "\n"))
	}

	sum := Summary{
		CreatedAt:      time.Now().UTC().Format(time.RFC3339),
		Hostname:       host,
		GOOS:           runtime.GOOS,
		GOARCH:         runtime.GOARCH,
		Version:        opts.Version,
		OutboundCount:  len(outFinds),
		PersistCount:   len(perFinds),
		ExposedCount:   len(expPorts),
		ContainerCount: len(contFinds),
		AuditTailLines: tailCount,
		BundlePath:     opts.OutputPath,
	}

	type fileBlob struct {
		name string
		data []byte
	}
	var blobs []fileBlob
	addJSON := func(name string, v any) error {
		b, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			return err
		}
		blobs = append(blobs, fileBlob{name: name, data: append(b, '\n')})
		return nil
	}
	if err := addJSON("summary.json", sum); err != nil {
		return Summary{}, err
	}
	if err := addJSON("outbound.json", outFinds); err != nil {
		return Summary{}, err
	}
	if err := addJSON("persist.json", perFinds); err != nil {
		return Summary{}, err
	}
	if err := addJSON("exposed_ports.json", expPorts); err != nil {
		return Summary{}, err
	}
	if err := addJSON("container_audit.json", contFinds); err != nil {
		return Summary{}, err
	}
	if len(auditTail) > 0 {
		blobs = append(blobs, fileBlob{name: "audit_tail.jsonl", data: auditTail})
	}

	var manifest strings.Builder
	for _, b := range blobs {
		h := sha256.Sum256(b.data)
		fmt.Fprintf(&manifest, "%s  %s\n", hex.EncodeToString(h[:]), b.name)
	}
	blobs = append(blobs, fileBlob{name: "SHA256SUMS", data: []byte(manifest.String())})

	if err := os.MkdirAll(filepath.Dir(opts.OutputPath), 0750); err != nil {
		return Summary{}, err
	}
	tmp := opts.OutputPath + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return Summary{}, err
	}
	gw := gzip.NewWriter(f)
	tw := tar.NewWriter(gw)
	now := time.Now().UTC()
	for _, b := range blobs {
		hdr := &tar.Header{
			Name:    b.name,
			Mode:    0600,
			Size:    int64(len(b.data)),
			ModTime: now,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			_ = tw.Close()
			_ = gw.Close()
			_ = f.Close()
			return Summary{}, err
		}
		if _, err := tw.Write(b.data); err != nil {
			_ = tw.Close()
			_ = gw.Close()
			_ = f.Close()
			return Summary{}, err
		}
	}
	if err := tw.Close(); err != nil {
		_ = gw.Close()
		_ = f.Close()
		return Summary{}, err
	}
	if err := gw.Close(); err != nil {
		_ = f.Close()
		return Summary{}, err
	}
	if err := f.Close(); err != nil {
		return Summary{}, err
	}
	if err := os.Rename(tmp, opts.OutputPath); err != nil {
		return Summary{}, err
	}
	finalRaw, err := os.ReadFile(opts.OutputPath)
	if err != nil {
		return Summary{}, err
	}
	finalSum := sha256.Sum256(finalRaw)
	sum.BundleSHA256 = hex.EncodeToString(finalSum[:])
	return sum, nil
}
