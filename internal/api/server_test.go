package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/openserverfirewall/osfw/internal/ipc"
)

type mockHandler struct {
	lastOp string
}

func (m *mockHandler) Handle(_ context.Context, req ipc.Request) ipc.Response {
	m.lastOp = req.Op
	if req.Op == "status" {
		return ipc.Response{ID: req.ID, OK: true, Data: map[string]any{
			"op":         req.Op,
			"mode":       "native",
			"inventory":  []string{"php 7.4.33"},
			"advisories": []string{"PHP-EOL"},
			"docker":     map[string]any{"detected": true},
		}}
	}
	return ipc.Response{ID: req.ID, OK: true, Data: map[string]any{"op": req.Op}}
}

func shaHex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func TestAPIServerConfigValidation(t *testing.T) {
	mh := &mockHandler{}
	if _, err := NewServer(Config{Enabled: true, Listen: ":9443"}, mh); err == nil {
		t.Fatalf("expected error without AllowedIPs/TLS/Tokens")
	}
	if _, err := NewServer(Config{
		Enabled:     true,
		Listen:      ":9443",
		TLSCertFile: "c.pem",
		TLSKeyFile:  "k.pem",
		AllowedIPs:  []netip.Prefix{netip.MustParsePrefix("198.51.100.1/32")},
	}, mh); err == nil {
		t.Fatalf("expected error without Tokens")
	}
	srv, err := NewServer(Config{
		Enabled:     true,
		Listen:      ":9443",
		TLSCertFile: "c.pem",
		TLSKeyFile:  "k.pem",
		AllowedIPs:  []netip.Prefix{netip.MustParsePrefix("198.51.100.1/32")},
		Tokens:      []TokenEntry{{Name: "ro", SHA256Hex: shaHex("secret"), Scopes: []Scope{ScopeRead}}},
	}, mh)
	if err != nil {
		t.Fatal(err)
	}
	if srv.TLSConfig().MinVersion != tls.VersionTLS13 {
		t.Fatalf("expected TLS 1.3 minimum version")
	}
}

func TestAPIServerIPLockSpoofedXFFAndScopes(t *testing.T) {
	mh := &mockHandler{}
	srv, err := NewServer(Config{
		Enabled:     true,
		Listen:      ":9443",
		TLSCertFile: "c.pem",
		TLSKeyFile:  "k.pem",
		AllowedIPs:  []netip.Prefix{netip.MustParsePrefix("198.51.100.10/32")},
		Tokens: []TokenEntry{
			{Name: "reader", SHA256Hex: shaHex("tok-read"), Scopes: []Scope{ScopeRead}},
			{Name: "banner", SHA256Hex: shaHex("tok-ban"), Scopes: []Scope{ScopeRead, ScopeBan}},
			{Name: "admin", SHA256Hex: shaHex("tok-admin"), Scopes: []Scope{ScopeRead, ScopeBan, ScopeAdmin}},
		},
	}, mh)
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	// 1. Disallowed peer IP spoofing X-Forwarded-For -> 403 Forbidden!
	req := httptest.NewRequest(http.MethodGet, "/v1/status", nil)
	req.RemoteAddr = "203.0.113.99:4444"
	req.Header.Set("X-Forwarded-For", "198.51.100.10")
	req.Header.Set("Authorization", "Bearer tok-admin")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on spoofed XFF from disallowed peer, got %d", rr.Code)
	}

	// 2. Allowed IP with missing/invalid token -> 401 Unauthorized
	req2 := httptest.NewRequest(http.MethodGet, "/v1/status", nil)
	req2.RemoteAddr = "198.51.100.10:5555"
	req2.Header.Set("Authorization", "Bearer wrong")
	rr2 := httptest.NewRecorder()
	h.ServeHTTP(rr2, req2)
	if rr2.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on invalid token, got %d", rr2.Code)
	}

	// 3. Allowed IP + read token on GET /v1/status -> 200 OK, sensitive recon fields redacted!
	req3 := httptest.NewRequest(http.MethodGet, "/v1/status", nil)
	req3.RemoteAddr = "198.51.100.10:5555"
	req3.Header.Set("Authorization", "Bearer tok-read")
	rr3 := httptest.NewRecorder()
	h.ServeHTTP(rr3, req3)
	if rr3.Code != http.StatusOK {
		t.Fatalf("expected 200 on status with read token, got %d", rr3.Code)
	}
	var roResp struct {
		Data map[string]any `json:"data"`
	}
	_ = json.Unmarshal(rr3.Body.Bytes(), &roResp)
	for _, hidden := range []string{"inventory", "advisories", "docker"} {
		if _, exists := roResp.Data[hidden]; exists {
			t.Fatalf("read-only token must NOT receive %q recon field: %v", hidden, roResp.Data)
		}
	}

	// 3b. Admin token receives full inventory/advisories/docker status.
	req3b := httptest.NewRequest(http.MethodGet, "/v1/status", nil)
	req3b.RemoteAddr = "198.51.100.10:5555"
	req3b.Header.Set("Authorization", "Bearer tok-admin")
	rr3b := httptest.NewRecorder()
	h.ServeHTTP(rr3b, req3b)
	var admResp struct {
		Data map[string]any `json:"data"`
	}
	_ = json.Unmarshal(rr3b.Body.Bytes(), &admResp)
	for _, visible := range []string{"inventory", "advisories", "docker"} {
		if _, exists := admResp.Data[visible]; !exists {
			t.Fatalf("admin token must receive %q field: %v", visible, admResp.Data)
		}
	}

	// 4. Read token calling POST /v1/bans -> 403 Forbidden
	req4 := httptest.NewRequest(http.MethodPost, "/v1/bans", bytes.NewBufferString(`{"target":"203.0.113.5/32"}`))
	req4.RemoteAddr = "198.51.100.10:5555"
	req4.Header.Set("Authorization", "Bearer tok-read")
	rr4 := httptest.NewRecorder()
	h.ServeHTTP(rr4, req4)
	if rr4.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for read token on POST /v1/bans, got %d", rr4.Code)
	}

	// 5. Ban token calling POST /v1/bans -> 200 OK
	req5 := httptest.NewRequest(http.MethodPost, "/v1/bans", bytes.NewBufferString(`{"target":"203.0.113.5/32"}`))
	req5.RemoteAddr = "198.51.100.10:5555"
	req5.Header.Set("Authorization", "Bearer tok-ban")
	rr5 := httptest.NewRecorder()
	h.ServeHTTP(rr5, req5)
	if rr5.Code != http.StatusOK || mh.lastOp != "apply_ban" {
		t.Fatalf("expected 200 apply_ban with ban token, got code=%d op=%q", rr5.Code, mh.lastOp)
	}

	// 6. MCP Streamable HTTP: tools/list succeeds, read token blocked on apply_ban tool
	mcpList := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	req6 := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(mcpList))
	req6.RemoteAddr = "198.51.100.10:5555"
	req6.Header.Set("Authorization", "Bearer tok-read")
	rr6 := httptest.NewRecorder()
	h.ServeHTTP(rr6, req6)
	if rr6.Code != http.StatusOK {
		t.Fatalf("expected 200 on MCP tools/list, got %d", rr6.Code)
	}
	var rpcResp map[string]any
	_ = json.Unmarshal(rr6.Body.Bytes(), &rpcResp)
	if rpcResp["result"] == nil {
		t.Fatalf("expected MCP tools/list result, got %s", rr6.Body.String())
	}

	mcpBan := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"apply_ban","arguments":{"target":"203.0.113.8/32"}}}`
	req7 := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(mcpBan))
	req7.RemoteAddr = "198.51.100.10:5555"
	req7.Header.Set("Authorization", "Bearer tok-read")
	rr7 := httptest.NewRecorder()
	h.ServeHTTP(rr7, req7)
	if rr7.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for read token calling MCP apply_ban, got %d", rr7.Code)
	}

	// 7. Prometheus /metrics endpoint returns 200 text exposition for read token without sensitive banners.
	req8 := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	req8.RemoteAddr = "198.51.100.10:5555"
	req8.Header.Set("Authorization", "Bearer tok-read")
	rr8 := httptest.NewRecorder()
	h.ServeHTTP(rr8, req8)
	if rr8.Code != http.StatusOK || !bytes.Contains(rr8.Body.Bytes(), []byte("nlkfw_dry_run")) || bytes.Contains(rr8.Body.Bytes(), []byte("PHP-EOL")) {
		t.Fatalf("unexpected /metrics response: code=%d body=%s", rr8.Code, rr8.Body.String())
	}

	// 8. SaaS REST endpoints: GET /v1/bans, GET /v1/explain, POST /v1/bans/batch
	req9 := httptest.NewRequest(http.MethodGet, "/v1/bans", nil)
	req9.RemoteAddr = "198.51.100.10:5555"
	req9.Header.Set("Authorization", "Bearer tok-read")
	rr9 := httptest.NewRecorder()
	h.ServeHTTP(rr9, req9)
	if rr9.Code != http.StatusOK || mh.lastOp != "list_bans" {
		t.Fatalf("expected 200 list_bans, got code=%d op=%q", rr9.Code, mh.lastOp)
	}

	req10 := httptest.NewRequest(http.MethodGet, "/v1/explain?ip=203.0.113.5", nil)
	req10.RemoteAddr = "198.51.100.10:5555"
	req10.Header.Set("Authorization", "Bearer tok-read")
	rr10 := httptest.NewRecorder()
	h.ServeHTTP(rr10, req10)
	if rr10.Code != http.StatusOK || mh.lastOp != "explain_ip" {
		t.Fatalf("expected 200 explain_ip, got code=%d op=%q", rr10.Code, mh.lastOp)
	}

	req11 := httptest.NewRequest(http.MethodPost, "/v1/bans/batch", bytes.NewBufferString(`{"bans":[{"target":"203.0.113.5","duration":"1h","reason":"saas abuse"},{"target":"not-an-ip"}]}`))
	req11.RemoteAddr = "198.51.100.10:5555"
	req11.Header.Set("Authorization", "Bearer tok-ban")
	req11.Header.Set("Idempotency-Key", "req-batch-1")
	rr11 := httptest.NewRecorder()
	h.ServeHTTP(rr11, req11)
	if rr11.Code != http.StatusOK || !bytes.Contains(rr11.Body.Bytes(), []byte(`"ok":true`)) || !bytes.Contains(rr11.Body.Bytes(), []byte(`"invalid target IP/CIDR"`)) {
		t.Fatalf("unexpected batch response: code=%d body=%s", rr11.Code, rr11.Body.String())
	}
}
