package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/openserverfirewall/osfw/internal/ipc"
	"github.com/openserverfirewall/osfw/internal/metrics"
	"github.com/openserverfirewall/osfw/pkg/protocol"
)

const maxBodyBytes = 1024 * 1024 // 1 MiB

// Server exposes REST JSON and Streamable HTTP MCP endpoints over TLS 1.3+,
// enforcing direct peer IP allowlisting and scoped Bearer token authentication.
type Server struct {
	cfg     Config
	handler ipc.Handler
}

// NewServer validates security invariants (AllowedIPs, TLS cert/key, scoped tokens) before returning.
func NewServer(cfg Config, handler ipc.Handler) (*Server, error) {
	if handler == nil {
		return nil, errors.New("ipc handler is required")
	}
	if cfg.Enabled {
		if cfg.TLSCertFile == "" || cfg.TLSKeyFile == "" {
			return nil, errors.New("api tls_cert_file and tls_key_file are required when enabled")
		}
		if len(cfg.AllowedIPs) == 0 {
			return nil, errors.New("api allowed_ips must be non-empty when enabled")
		}
		if len(cfg.Tokens) == 0 {
			return nil, errors.New("at least one scoped API token is required when enabled")
		}
	}
	canon := make([]netip.Prefix, 0, len(cfg.AllowedIPs))
	for _, p := range cfg.AllowedIPs {
		cp, err := protocol.CanonicalPrefix(p)
		if err != nil {
			return nil, err
		}
		canon = append(canon, cp)
	}
	cfg.AllowedIPs = canon
	return &Server{cfg: cfg, handler: handler}, nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) withAuth(w http.ResponseWriter, r *http.Request) (TokenEntry, bool) {
	if !s.isAllowedPeer(r) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "peer IP not allowed"})
		return TokenEntry{}, false
	}
	tok, ok := s.authenticateToken(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "invalid or missing bearer token"})
		return TokenEntry{}, false
	}
	return tok, true
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/status", s.handleStatus)
	mux.HandleFunc("/v1/bans", s.handleBans)
	mux.HandleFunc("/v1/bans/batch", s.handleBansBatch)
	mux.HandleFunc("/v1/events", s.handleEvents)
	mux.HandleFunc("/v1/explain", s.handleExplain)
	mux.HandleFunc("/v1/confirm", s.handleConfirm)
	mux.HandleFunc("/metrics", s.handleMetrics)
	mux.HandleFunc("/mcp", s.handleMCP)
	return mux
}

const maxBatchBans = 100

func parseBanTarget(raw string) (netip.Prefix, error) {
	s := strings.TrimSpace(raw)
	pref, err := netip.ParsePrefix(s)
	if err != nil {
		a, aerr := netip.ParseAddr(s)
		if aerr != nil {
			return netip.Prefix{}, err
		}
		u := a.Unmap()
		pref = netip.PrefixFrom(u, u.BitLen())
	}
	return protocol.CanonicalPrefix(pref)
}

func (s *Server) handleExplain(w http.ResponseWriter, r *http.Request) {
	tok, ok := s.withAuth(w, r)
	if !ok {
		return
	}
	if !tok.HasScope(ScopeRead) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "missing read scope"})
		return
	}
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	ip := strings.TrimSpace(r.URL.Query().Get("ip"))
	if _, err := netip.ParseAddr(ip); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "valid ip query param required"})
		return
	}
	resp := s.handler.Handle(r.Context(), ipc.Request{ID: "rest-explain", Op: "explain_ip", Target: ip})
	code := http.StatusOK
	if !resp.OK {
		code = http.StatusBadRequest
	}
	writeJSON(w, code, resp)
}

func (s *Server) handleBansBatch(w http.ResponseWriter, r *http.Request) {
	tok, ok := s.withAuth(w, r)
	if !ok {
		return
	}
	if !tok.HasScope(ScopeBan) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "missing ban scope"})
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	var body struct {
		Bans []struct {
			Target    string `json:"target"`
			Direction string `json:"direction"`
			Duration  string `json:"duration"`
			Reason    string `json:"reason"`
		} `json:"bans"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid JSON"})
		return
	}
	if len(body.Bans) == 0 || len(body.Bans) > maxBatchBans {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "bans must contain 1..100 items"})
		return
	}
	baseKey := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	type itemResult struct {
		Target string `json:"target"`
		OK     bool   `json:"ok"`
		Error  string `json:"error,omitempty"`
	}
	results := make([]itemResult, 0, len(body.Bans))
	for _, b := range body.Bans {
		pref, err := parseBanTarget(b.Target)
		if err != nil {
			results = append(results, itemResult{Target: b.Target, OK: false, Error: "invalid target IP/CIDR"})
			continue
		}
		var dur time.Duration
		if b.Duration != "" {
			d, err := time.ParseDuration(b.Duration)
			if err != nil || d < 0 {
				results = append(results, itemResult{Target: pref.String(), OK: false, Error: "invalid duration"})
				continue
			}
			dur = d
		}
		idem := ""
		if baseKey != "" {
			idem = baseKey + ":" + pref.String()
		}
		resp := s.handler.Handle(r.Context(), ipc.Request{
			ID:             "rest-ban-batch",
			IdempotencyKey: idem,
			Op:             "apply_ban",
			Ban: &protocol.BanRequest{
				Target:    pref,
				Direction: protocol.Direction(b.Direction),
				Duration:  dur,
				Reason:    b.Reason,
				Source:    "api:" + tok.Name,
			},
		})
		results = append(results, itemResult{Target: pref.String(), OK: resp.OK, Error: resp.Error})
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "results": results})
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	tok, ok := s.withAuth(w, r)
	if !ok {
		return
	}
	if !tok.HasScope(ScopeRead) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "missing read scope"})
		return
	}
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	resp := s.handler.Handle(r.Context(), ipc.Request{ID: "prom-metrics", Op: "status"})
	if !resp.OK {
		writeJSON(w, http.StatusInternalServerError, resp)
		return
	}
	var snap metrics.Snapshot
	if m, ok := resp.Data.(map[string]any); ok {
		snap.Mode, _ = m["mode"].(string)
		snap.DryRun, _ = m["dry_run"].(bool)
		snap.RingLen = toInt(m["ring_len"])
		snap.RingDropped = toUint64(m["ring_dropped"])
		snap.TrackedIPs = toInt(m["tracked_ips"])
		snap.RejectedBans = toUint64(m["rejected"])
		if raw, err := json.Marshal(m["advisories"]); err == nil {
			var list []any
			if json.Unmarshal(raw, &list) == nil {
				snap.AdvisoryCount = len(list)
			}
		}
		if raw, err := json.Marshal(m["docker"]); err == nil {
			var d struct {
				Bridges []string `json:"bridges"`
			}
			if json.Unmarshal(raw, &d) == nil {
				snap.DockerBridges = len(d.Bridges)
			}
		}
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(metrics.RenderPrometheus(snap)))
}

func toInt(v any) int {
	switch n := v.(type) {
	case int:
		return n
	case float64:
		return int(n)
	default:
		return 0
	}
}

func toUint64(v any) uint64 {
	switch n := v.(type) {
	case uint64:
		return n
	case int:
		if n > 0 {
			return uint64(n)
		}
	case float64:
		if n > 0 {
			return uint64(n)
		}
	}
	return 0
}

func redactStatusForScope(resp ipc.Response, tok TokenEntry) ipc.Response {
	if tok.HasScope(ScopeAdmin) || !resp.OK || resp.Data == nil {
		return resp
	}
	m, ok := resp.Data.(map[string]any)
	if !ok {
		return resp
	}
	filtered := make(map[string]any, len(m))
	for k, v := range m {
		// Hide host recon map (binary paths, raw banners, unpatched CVEs, Docker subnets)
		// from read-only monitoring tokens; require admin scope or local root IPC.
		if k == "inventory" || k == "advisories" || k == "docker" {
			continue
		}
		filtered[k] = v
	}
	resp.Data = filtered
	return resp
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	tok, ok := s.withAuth(w, r)
	if !ok {
		return
	}
	if !tok.HasScope(ScopeRead) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "missing read scope"})
		return
	}
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	resp := redactStatusForScope(s.handler.Handle(r.Context(), ipc.Request{ID: "rest-status", Op: "status"}), tok)
	code := http.StatusOK
	if !resp.OK {
		code = http.StatusInternalServerError
	}
	writeJSON(w, code, resp)
}

func (s *Server) handleBans(w http.ResponseWriter, r *http.Request) {
	tok, ok := s.withAuth(w, r)
	if !ok {
		return
	}
	if r.Method == http.MethodGet {
		if !tok.HasScope(ScopeRead) {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "missing read scope"})
			return
		}
		resp := s.handler.Handle(r.Context(), ipc.Request{ID: "rest-list-bans", Op: "list_bans"})
		code := http.StatusOK
		if !resp.OK {
			code = http.StatusInternalServerError
		}
		writeJSON(w, code, resp)
		return
	}
	if !tok.HasScope(ScopeBan) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "missing ban scope"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	switch r.Method {
	case http.MethodPost:
		var body struct {
			Target    string `json:"target"`
			Direction string `json:"direction"`
			Duration  string `json:"duration"`
			Reason    string `json:"reason"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid JSON"})
			return
		}
		pref, err := parseBanTarget(body.Target)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid target IP/CIDR"})
			return
		}
		var dur time.Duration
		if body.Duration != "" {
			d, err := time.ParseDuration(body.Duration)
			if err != nil || d < 0 {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid duration"})
				return
			}
			dur = d
		}
		ban := &protocol.BanRequest{
			Target:    pref,
			Direction: protocol.Direction(body.Direction),
			Duration:  dur,
			Reason:    body.Reason,
			Source:    "api:" + tok.Name,
		}
		resp := s.handler.Handle(r.Context(), ipc.Request{
			ID:             "rest-ban",
			IdempotencyKey: strings.TrimSpace(r.Header.Get("Idempotency-Key")),
			Op:             "apply_ban",
			Ban:            ban,
		})
		code := http.StatusOK
		if !resp.OK {
			code = http.StatusForbidden
		}
		writeJSON(w, code, resp)
	case http.MethodDelete:
		target := strings.TrimSpace(r.URL.Query().Get("target"))
		if target == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "target query param required"})
			return
		}
		resp := s.handler.Handle(r.Context(), ipc.Request{ID: "rest-unban", Op: "remove_ban", Target: target})
		code := http.StatusOK
		if !resp.OK {
			code = http.StatusBadRequest
		}
		writeJSON(w, code, resp)
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
	}
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	tok, ok := s.withAuth(w, r)
	if !ok {
		return
	}
	if !tok.HasScope(ScopeBan) && !tok.HasScope(ScopeAdmin) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "missing ban/admin scope"})
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	var ev protocol.SecurityEvent
	if err := json.NewDecoder(r.Body).Decode(&ev); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid event JSON"})
		return
	}
	resp := s.handler.Handle(r.Context(), ipc.Request{ID: "rest-event", Op: "submit_event", Event: &ev})
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleConfirm(w http.ResponseWriter, r *http.Request) {
	tok, ok := s.withAuth(w, r)
	if !ok {
		return
	}
	if !tok.HasScope(ScopeAdmin) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "missing admin scope"})
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	resp := s.handler.Handle(r.Context(), ipc.Request{ID: "rest-confirm", Op: "confirm_policy", Target: id})
	code := http.StatusOK
	if !resp.OK {
		code = http.StatusBadRequest
	}
	writeJSON(w, code, resp)
}

func (s *Server) handleMCP(w http.ResponseWriter, r *http.Request) {
	tok, ok := s.withAuth(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	var rpc struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      any             `json:"id"`
		Method  string          `json:"method"`
		Params  json.RawMessage `json:"params"`
	}
	if err := json.NewDecoder(r.Body).Decode(&rpc); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"jsonrpc": "2.0", "id": nil, "error": map[string]any{"code": -32700, "message": "parse error"}})
		return
	}

	switch rpc.Method {
	case "initialize":
		writeJSON(w, http.StatusOK, map[string]any{
			"jsonrpc": "2.0",
			"id":      rpc.ID,
			"result": map[string]any{
				"protocolVersion": "2024-11-05",
				"serverInfo":      map[string]any{"name": "osfw", "version": "1.0.0"},
				"capabilities":    map[string]any{"tools": map[string]any{}},
			},
		})
	case "tools/list":
		writeJSON(w, http.StatusOK, map[string]any{
			"jsonrpc": "2.0",
			"id":      rpc.ID,
			"result": map[string]any{
				"tools": []map[string]any{
					{"name": "status", "description": "Inspect daemon status, threats, and ring metrics"},
					{"name": "list_bans", "description": "List currently active firewall bans (requires read scope)"},
					{"name": "explain_ip", "description": "Explain correlation score and whitelist status for an IP (requires read scope)"},
					{"name": "apply_ban", "description": "Apply a WhitelistGuard-checked IP/CIDR ban (requires ban scope)"},
					{"name": "remove_ban", "description": "Remove an IP/CIDR ban (requires ban scope)"},
					{"name": "confirm_policy", "description": "Confirm a pending dead-man's switch change (requires admin scope)"},
				},
			},
		})
	case "tools/call":
		var call struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(rpc.Params, &call); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"jsonrpc": "2.0", "id": rpc.ID, "error": map[string]any{"code": -32602, "message": "invalid params"}})
			return
		}
		s.dispatchMCPTool(r.Context(), w, tok, rpc.ID, call.Name, call.Arguments)
	default:
		writeJSON(w, http.StatusOK, map[string]any{"jsonrpc": "2.0", "id": rpc.ID, "error": map[string]any{"code": -32601, "message": "method not found"}})
	}
}

func (s *Server) dispatchMCPTool(ctx context.Context, w http.ResponseWriter, tok TokenEntry, id any, name string, args json.RawMessage) {
	switch name {
	case "list_bans":
		if !tok.HasScope(ScopeRead) {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "missing read scope"})
			return
		}
		resp := s.handler.Handle(ctx, ipc.Request{ID: "mcp-list-bans", Op: "list_bans"})
		writeJSON(w, http.StatusOK, map[string]any{"jsonrpc": "2.0", "id": id, "result": resp})
	case "explain_ip":
		if !tok.HasScope(ScopeRead) {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "missing read scope"})
			return
		}
		var a struct {
			IP string `json:"ip"`
		}
		_ = json.Unmarshal(args, &a)
		resp := s.handler.Handle(ctx, ipc.Request{ID: "mcp-explain-ip", Op: "explain_ip", Target: strings.TrimSpace(a.IP)})
		writeJSON(w, http.StatusOK, map[string]any{"jsonrpc": "2.0", "id": id, "result": resp})
	case "status":
		if !tok.HasScope(ScopeRead) {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "missing read scope"})
			return
		}
		resp := redactStatusForScope(s.handler.Handle(ctx, ipc.Request{ID: "mcp-status", Op: "status"}), tok)
		writeJSON(w, http.StatusOK, map[string]any{"jsonrpc": "2.0", "id": id, "result": resp})
	case "apply_ban":
		if !tok.HasScope(ScopeBan) {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "missing ban scope"})
			return
		}
		var a struct {
			Target string `json:"target"`
			Reason string `json:"reason"`
		}
		if err := json.Unmarshal(args, &a); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid arguments"})
			return
		}
		pref, err := netip.ParsePrefix(strings.TrimSpace(a.Target))
		if err != nil {
			addr, aerr := netip.ParseAddr(strings.TrimSpace(a.Target))
			if aerr != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid target"})
				return
			}
			u := addr.Unmap()
			pref = netip.PrefixFrom(u, u.BitLen())
		}
		resp := s.handler.Handle(ctx, ipc.Request{ID: "mcp-ban", Op: "apply_ban", Ban: &protocol.BanRequest{Target: pref, Reason: a.Reason, Source: "mcp:" + tok.Name}})
		writeJSON(w, http.StatusOK, map[string]any{"jsonrpc": "2.0", "id": id, "result": resp})
	case "remove_ban":
		if !tok.HasScope(ScopeBan) {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "missing ban scope"})
			return
		}
		var a struct {
			Target string `json:"target"`
		}
		_ = json.Unmarshal(args, &a)
		resp := s.handler.Handle(ctx, ipc.Request{ID: "mcp-unban", Op: "remove_ban", Target: a.Target})
		writeJSON(w, http.StatusOK, map[string]any{"jsonrpc": "2.0", "id": id, "result": resp})
	case "confirm_policy":
		if !tok.HasScope(ScopeAdmin) {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "missing admin scope"})
			return
		}
		var a struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal(args, &a)
		resp := s.handler.Handle(ctx, ipc.Request{ID: "mcp-confirm", Op: "confirm_policy", Target: a.ID})
		writeJSON(w, http.StatusOK, map[string]any{"jsonrpc": "2.0", "id": id, "result": resp})
	default:
		writeJSON(w, http.StatusOK, map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": -32601, "message": "unknown tool"}})
	}
}
