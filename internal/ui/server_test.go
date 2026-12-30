package ui

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openserverfirewall/osfw/internal/ipc"
	"github.com/openserverfirewall/osfw/internal/policy"
)

type stubHandler struct{}

func (stubHandler) Handle(_ context.Context, req ipc.Request) ipc.Response {
	return ipc.Response{ID: req.ID, OK: true, Data: map[string]any{
		"mode":        "native",
		"dry_run":     false,
		"tracked_ips": 1,
		"docker":      map[string]any{"detected": true, "bridges": []string{"docker0"}},
		"advisories":  []map[string]any{{"id": "CVE-2024-4577", "component": "php", "version": "8.2.15", "severity": "critical"}},
	}}
}

func TestUIServerSecurityHeadersIPLockAndScore(t *testing.T) {
	tok := "ui-secret"
	sum := sha256.Sum256([]byte(tok))
	srv := NewServer(Config{
		TokenSHA256: hex.EncodeToString(sum[:]),
		Policy:      policy.DefaultPolicy(),
	}, stubHandler{})
	h := srv.Handler()

	// Non-loopback peer IP blocked even with spoofed X-Forwarded-For.
	r1 := httptest.NewRequest(http.MethodGet, "/", nil)
	r1.RemoteAddr = "203.0.113.50:1234"
	r1.Header.Set("X-Forwarded-For", "127.0.0.1")
	w1 := httptest.NewRecorder()
	h.ServeHTTP(w1, r1)
	if w1.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-loopback peer, got %d", w1.Code)
	}

	// Loopback index serves embedded HTML with CSP and X-Frame-Options: DENY.
	r2 := httptest.NewRequest(http.MethodGet, "/", nil)
	r2.RemoteAddr = "127.0.0.1:4567"
	w2 := httptest.NewRecorder()
	h.ServeHTTP(w2, r2)
	if w2.Code != http.StatusOK || !strings.Contains(w2.Body.String(), "Open Server Firewall (OSFW)") {
		t.Fatalf("expected embedded HTML, got code=%d", w2.Code)
	}
	if w2.Header().Get("X-Frame-Options") != "DENY" || w2.Header().Get("Content-Security-Policy") == "" {
		t.Fatalf("missing security headers: %+v", w2.Header())
	}

	// Unauthenticated /ui/api/score rejected.
	r3 := httptest.NewRequest(http.MethodGet, "/ui/api/score", nil)
	r3.RemoteAddr = "127.0.0.1:4567"
	w3 := httptest.NewRecorder()
	h.ServeHTTP(w3, r3)
	if w3.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", w3.Code)
	}

	// Authenticated /ui/api/score returns posture score JSON.
	r4 := httptest.NewRequest(http.MethodGet, "/ui/api/score", nil)
	r4.RemoteAddr = "127.0.0.1:4567"
	r4.Header.Set("Authorization", "Bearer "+tok)
	w4 := httptest.NewRecorder()
	h.ServeHTTP(w4, r4)
	if w4.Code != http.StatusOK || !strings.Contains(w4.Body.String(), `"grade"`) {
		t.Fatalf("expected scored report JSON, got code=%d body=%s", w4.Code, w4.Body.String())
	}
}
