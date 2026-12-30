package policy

import (
	"strings"
	"testing"
)

func TestLoadProfileInheritanceAndExplain(t *testing.T) {
	yamlCfg := []byte(`
schema: nlkfw.config.v1
extends: hosting
ports:
  inbound:
    tcp: [22, 80, 443, 2222]
`)
	eff, err := LoadBytes(yamlCfg, "test.yaml")
	if err != nil {
		t.Fatalf("LoadBytes failed: %v", err)
	}
	if eff.Policy.Updates.Binary.Mode != "notify_and_stage" {
		t.Fatalf("expected inherited updates.binary.mode=notify_and_stage, got %q", eff.Policy.Updates.Binary.Mode)
	}
	if eff.Policy.Bans.Direction != "both" {
		t.Fatalf("expected inherited bans.direction=both, got %q", eff.Policy.Bans.Direction)
	}
	if len(eff.Policy.Ports.Inbound.TCP) != 4 {
		t.Fatalf("expected 4 inbound TCP ports, got %v", eff.Policy.Ports.Inbound.TCP)
	}
	if src, ok := eff.Sources["ports.inbound.tcp"]; !ok || src.Origin != "file:test.yaml" {
		t.Fatalf("expected ports.inbound.tcp origin file:test.yaml, got %+v", src)
	}
	if src, ok := eff.Sources["updates.binary.mode"]; !ok || src.Origin != "profile:hosting" {
		t.Fatalf("expected updates.binary.mode origin profile:hosting, got %+v", src)
	}
	if len(eff.Explain()) == 0 {
		t.Fatalf("expected non-empty Explain()")
	}
}

func TestValidateRejectsInvalidConfigs(t *testing.T) {
	t.Run("api enabled without allowed_ips", func(t *testing.T) {
		p := DefaultPolicy()
		p.API.Enabled = true
		p.API.TLSCertFile = "/etc/nlkfw/cert.pem"
		p.API.TLSKeyFile = "/etc/nlkfw/key.pem"
		if err := p.Validate(); err == nil {
			t.Fatalf("expected error for api.enabled without allowed_ips")
		}
	})

	t.Run("port out of range", func(t *testing.T) {
		p := DefaultPolicy()
		p.Ports.Inbound.TCP = []int{70000}
		if err := p.Validate(); err == nil {
			t.Fatalf("expected error for port 70000")
		}
	})

	t.Run("invalid mode", func(t *testing.T) {
		p := DefaultPolicy()
		p.Mode = "magic"
		if err := p.Validate(); err == nil {
			t.Fatalf("expected error for invalid mode")
		}
	})

	t.Run("unknown profile", func(t *testing.T) {
		if _, err := LoadBytes([]byte("schema: nlkfw.config.v1\nextends: nonexistent\n"), "x.yaml"); err == nil {
			t.Fatalf("expected error for unknown profile")
		}
	})
}

func TestDiffReportsChanges(t *testing.T) {
	prev := DefaultPolicy()
	prev.Ports.Inbound.TCP = []int{22, 80, 443}
	prev.DryRun = true

	next := prev
	next.Ports.Inbound.TCP = []int{22, 443, 8443}
	next.DryRun = false

	lines := Diff(&prev, &next)
	joined := strings.Join(lines, "\n")
	if !strings.Contains(joined, "8443") || !strings.Contains(joined, "80") || !strings.Contains(joined, "dry_run") {
		t.Fatalf("expected diff to mention added 8443, removed 80, and dry_run flip; got:\n%s", joined)
	}
}
