package linuxfw

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/openserverfirewall/osfw/pkg/protocol"
)

func TestCsfDriverArgsBackoffAndSanitization(t *testing.T) {
	var calls [][]string
	attempts := 0
	runner := func(_ context.Context, _ string, args ...string) (string, error) {
		attempts++
		if attempts == 1 {
			return "", errors.New("locked: /var/lib/csf/lock exists")
		}
		calls = append(calls, args)
		return "OK", nil
	}

	drv := NewCsfDriver("/usr/sbin/csf", "/var/lib/csf/lock", runner)
	err := drv.ApplyBatch(context.Background(), []protocol.BanRequest{
		{Target: netip.MustParsePrefix("203.0.113.5/32"), Duration: time.Hour, Reason: "ssh; rm -rf /\n"},
		{Target: netip.MustParsePrefix("203.0.113.6/32"), Duration: 0, Reason: "perm"},
	}, []netip.Prefix{netip.MustParsePrefix("203.0.113.7/32")})
	if err != nil {
		t.Fatalf("ApplyBatch failed: %v", err)
	}
	if attempts < 2 {
		t.Fatalf("expected lock retry backoff")
	}
	if !slices.Equal(calls[0][:3], []string{"-td", "203.0.113.5", "3600"}) {
		t.Fatalf("unexpected temp ban args: %v", calls[0])
	}
	if strings.ContainsAny(calls[0][3], "\r\n;") {
		t.Fatalf("expected sanitized reason, got %q", calls[0][3])
	}
	if !slices.Equal(calls[1][:2], []string{"-d", "203.0.113.6"}) {
		t.Fatalf("unexpected perm ban args: %v", calls[1])
	}
}

func TestCheckCsgetAndK8sCNIHelpers(t *testing.T) {
	dir := t.TempDir()
	if active, _ := CheckCsgetStatus(dir); active {
		t.Fatalf("expected inactive csget when absent")
	}
	_ = os.WriteFile(filepath.Join(dir, "csget"), []byte("#!/bin/sh\n"), 0o600)
	if active, warn := CheckCsgetStatus(dir); !active || warn == "" {
		t.Fatalf("expected active csget warning, got (%v, %q)", active, warn)
	}
	for _, ifc := range []string{"cni0", "flannel.1", "cali1234", "cilium_host", "kube-ipvs0", "lo"} {
		if !IsProtectedCNIInterface(ifc) {
			t.Fatalf("expected %s to be protected CNI interface", ifc)
		}
	}
	if IsProtectedCNIInterface("eth0") || IsProtectedCNIInterface("ens3") {
		t.Fatalf("eth0/ens3 must NOT be classified as CNI interfaces")
	}
	if len(DefaultK8sProtectedCIDRs()) < 3 {
		t.Fatalf("expected default K8s protected CIDRs")
	}
}
