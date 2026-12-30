package policy

import (
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestReviewFixesPolicyAndCSFImport(t *testing.T) {
	t.Run("YAML unknown field typo rejected", func(t *testing.T) {
		_, err := LoadBytes([]byte("schema: nlkfw.config.v1\nextends: hosting\ndryrun: true\n"), "typo.yaml")
		if err == nil {
			t.Fatalf("expected unknown field 'dryrun' to be rejected")
		}
	})

	t.Run("Validate rejects NaN/Inf MaxDeltaRatio, negative caps, and bad API.Listen", func(t *testing.T) {
		p := DefaultPolicy()
		p.Updates.Feeds.MaxDeltaRatio = math.NaN()
		if err := p.Validate(); err == nil {
			t.Fatalf("expected NaN MaxDeltaRatio to be rejected")
		}
		p2 := DefaultPolicy()
		p2.Updates.Feeds.MaxDeltaRatio = math.Inf(1)
		if err := p2.Validate(); err == nil {
			t.Fatalf("expected Inf MaxDeltaRatio to be rejected")
		}
		p3 := DefaultPolicy()
		p3.Updates.Feeds.MaxEntries = -5
		if err := p3.Validate(); err == nil {
			t.Fatalf("expected negative MaxEntries to be rejected")
		}
		p4 := DefaultPolicy()
		p4.API.Enabled = true
		p4.API.AllowedIPs = []string{"198.51.100.1"}
		p4.API.TLSCertFile = "cert.pem"
		p4.API.TLSKeyFile = "key.pem"
		p4.API.Listen = "not-a-host-port"
		if err := p4.Validate(); err == nil {
			t.Fatalf("expected invalid API.Listen to be rejected")
		}
	})

	t.Run("ImportCSF parses UDP6, prefers s= over d=, flags LF_ for review, warns on malformed rules", func(t *testing.T) {
		dir := t.TempDir()
		conf := "TCP_IN = \"22,80\"\nUDP6_IN = \"443,5353\"\nPORTFLOOD = \"broken\"\nLF_SSHD = \"5\"\n"
		allow := "tcp|out|d=198.51.100.99|s=198.51.100.10\nnot-an-ip-line\n"
		_ = os.WriteFile(filepath.Join(dir, "csf.conf"), []byte(conf), 0o600)
		_ = os.WriteFile(filepath.Join(dir, "csf.allow"), []byte(allow), 0o600)

		rep, err := ImportCSF(dir)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(rep.Policy.Ports.Inbound.UDP, 5353) {
			t.Fatalf("expected UDP6_IN port 5353 imported, got %v", rep.Policy.Ports.Inbound.UDP)
		}
		if !slices.Contains(rep.Policy.Whitelist.StaticIPs, "198.51.100.10") || slices.Contains(rep.Policy.Whitelist.StaticIPs, "198.51.100.99") {
			t.Fatalf("expected s= (198.51.100.10) preferred over d= (198.51.100.99), got %v", rep.Policy.Whitelist.StaticIPs)
		}
		if len(rep.Warnings) < 2 {
			t.Fatalf("expected warnings for malformed PORTFLOOD and csf.allow line, got %v", rep.Warnings)
		}
		if !strings.Contains(strings.Join(rep.ManualReview, "\n"), "LF_SSHD") {
			t.Fatalf("expected unparsed LF_SSHD in ManualReview, got %v", rep.ManualReview)
		}
	})
}
