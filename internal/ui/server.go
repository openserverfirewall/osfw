package ui

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/openserverfirewall/osfw/internal/advisory"
	"github.com/openserverfirewall/osfw/internal/auditcheck"
	"github.com/openserverfirewall/osfw/internal/containercheck"
	"github.com/openserverfirewall/osfw/internal/core"
	"github.com/openserverfirewall/osfw/internal/docker"
	"github.com/openserverfirewall/osfw/internal/ipc"
	"github.com/openserverfirewall/osfw/internal/malware"
	"github.com/openserverfirewall/osfw/internal/outbound"
	"github.com/openserverfirewall/osfw/internal/persist"
	"github.com/openserverfirewall/osfw/internal/policy"
	"github.com/openserverfirewall/osfw/internal/reputation"
	"github.com/openserverfirewall/osfw/internal/tlscheck"
	"github.com/openserverfirewall/osfw/internal/waap"
	"github.com/openserverfirewall/osfw/pkg/protocol"
)

//go:embed index.html
var indexHTML []byte

// Config configures the embedded single-binary web panel server.
type Config struct {
	AllowedIPs  []netip.Prefix
	TokenSHA256 string // optional hex SHA-256 Bearer/cookie auth (recommended on non-loopback)
	Policy      policy.Policy
	OSFamily    string
	CsgetActive bool
}

// Server serves the embedded responsive Web Panel strictly locked to AllowedIPs.
type Server struct {
	cfg     Config
	handler ipc.Handler
}

// NewServer constructs a UI server defaulting AllowedIPs strictly to loopback if empty.
func NewServer(cfg Config, handler ipc.Handler) *Server {
	if len(cfg.AllowedIPs) == 0 {
		cfg.AllowedIPs = []netip.Prefix{
			netip.MustParsePrefix("127.0.0.1/32"),
			netip.MustParsePrefix("::1/128"),
		}
	}
	return &Server{cfg: cfg, handler: handler}
}

func (s *Server) isAllowed(r *http.Request) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	a, err := netip.ParseAddr(strings.TrimSpace(host))
	if err != nil {
		return false
	}
	u := a.Unmap()
	for _, p := range s.cfg.AllowedIPs {
		if p.Contains(u) {
			return true
		}
	}
	return false
}

func (s *Server) isAuthorized(r *http.Request) bool {
	want := strings.ToLower(strings.TrimSpace(s.cfg.TokenSHA256))
	if want == "" {
		return true
	}
	tok := strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
	if tok == "" {
		if c, err := r.Cookie("tw_token"); err == nil {
			tok = c.Value
		}
	}
	if tok == "" {
		return false
	}
	sum := sha256.Sum256([]byte(tok))
	got := hex.EncodeToString(sum[:])
	return len(want) == 64 && subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

func setSecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; frame-ancestors 'none'")
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		setSecurityHeaders(w)
		if !s.isAllowed(r) {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "peer IP not allowed"})
			return
		}
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(indexHTML)
	})
	mux.HandleFunc("/ui/api/status", s.handleStatus)
	mux.HandleFunc("/ui/api/score", s.handleScore)
	mux.HandleFunc("/ui/api/explain", s.handleExplain)
	mux.HandleFunc("/ui/api/ban", s.handleBan)
	mux.HandleFunc("/ui/api/unban", s.handleUnban)
	mux.HandleFunc("/ui/api/confirm", s.handleConfirm)
	mux.HandleFunc("/ui/api/waap", s.handleWAAP)
	mux.HandleFunc("/ui/api/malware", s.handleMalware)
	mux.HandleFunc("/ui/api/rbl", s.handleRBL)
	mux.HandleFunc("/ui/api/replay", s.handleReplay)
	mux.HandleFunc("/ui/api/suite", s.handleSuite)
	return mux
}

func (s *Server) handleSuite(w http.ResponseWriter, r *http.Request) {
	if !s.guard(w, r) {
		return
	}
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	outFinds := outbound.ScanLive()
	perFinds := persist.ScanLive()
	expPorts := tlscheck.ScanLiveExposedPorts()
	contFinds, hasDocker, contErr := containercheck.ScanLive(r.Context())
	errMsg := ""
	if contErr != nil {
		errMsg = contErr.Error()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true,
		"data": map[string]any{
			"outbound":        outFinds,
			"persist":         perFinds,
			"exposed_ports":   expPorts,
			"docker_detected": hasDocker,
			"containers":      contFinds,
			"container_error": errMsg,
		},
	})
}

func (s *Server) handleWAAP(w http.ResponseWriter, r *http.Request) {
	if !s.guard(w, r) {
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	var body struct {
		LogPath string `json:"log_path"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil || strings.TrimSpace(body.LogPath) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "log_path required"})
		return
	}
	rep, err := waap.AnalyzeLogFile(strings.TrimSpace(body.LogPath), 5)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": rep})
}

func (s *Server) handleMalware(w http.ResponseWriter, r *http.Request) {
	if !s.guard(w, r) {
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	var body struct {
		Dir string `json:"dir"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil || strings.TrimSpace(body.Dir) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "dir required"})
		return
	}
	rep, err := malware.ScanDir(strings.TrimSpace(body.Dir), 50000)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": rep})
}

func (s *Server) handleRBL(w http.ResponseWriter, r *http.Request) {
	if !s.guard(w, r) {
		return
	}
	ipStr := strings.TrimSpace(r.URL.Query().Get("ip"))
	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "valid public IPv4 required"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	rep, err := reputation.CheckIPv4(ctx, addr, nil, nil)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": rep})
}

func (s *Server) handleReplay(w http.ResponseWriter, r *http.Request) {
	if !s.guard(w, r) {
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	var body struct {
		LogPath string `json:"log_path"`
		Service string `json:"service"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil || strings.TrimSpace(body.LogPath) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "log_path required"})
		return
	}
	svc := strings.TrimSpace(body.Service)
	if svc == "" {
		svc = "httpd"
	}
	rep, err := core.ReplayLogFile(strings.TrimSpace(body.LogPath), svc, s.cfg.Policy, nil, time.Now().UTC())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": rep})
}

func (s *Server) guard(w http.ResponseWriter, r *http.Request) bool {
	setSecurityHeaders(w)
	if !s.isAllowed(r) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "peer IP not allowed"})
		return false
	}
	if !s.isAuthorized(r) {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
		return false
	}
	return true
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	if !s.guard(w, r) {
		return
	}
	resp := s.handler.Handle(r.Context(), ipc.Request{ID: "ui-status", Op: "status"})
	code := http.StatusOK
	if !resp.OK {
		code = http.StatusInternalServerError
	}
	writeJSON(w, code, resp)
}

func (s *Server) handleScore(w http.ResponseWriter, r *http.Request) {
	if !s.guard(w, r) {
		return
	}
	resp := s.handler.Handle(r.Context(), ipc.Request{ID: "ui-score", Op: "status"})
	var dk docker.Info
	var finds []advisory.Finding
	if resp.OK {
		if m, ok := resp.Data.(map[string]any); ok {
			if raw, err := json.Marshal(m["docker"]); err == nil {
				_ = json.Unmarshal(raw, &dk)
			}
			if raw, err := json.Marshal(m["advisories"]); err == nil {
				_ = json.Unmarshal(raw, &finds)
			}
		}
	}
	rep := auditcheck.Evaluate(auditcheck.Input{
		Policy:      s.cfg.Policy,
		Docker:      dk,
		Findings:    finds,
		CsgetActive: s.cfg.CsgetActive,
		OSFamily:    s.cfg.OSFamily,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": rep})
}

func (s *Server) handleExplain(w http.ResponseWriter, r *http.Request) {
	if !s.guard(w, r) {
		return
	}
	ip := strings.TrimSpace(r.URL.Query().Get("ip"))
	if ip == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "ip query param required"})
		return
	}
	resp := s.handler.Handle(r.Context(), ipc.Request{ID: "ui-explain", Op: "explain_ip", Target: ip})
	code := http.StatusOK
	if !resp.OK {
		code = http.StatusBadRequest
	}
	writeJSON(w, code, resp)
}

func (s *Server) handleBan(w http.ResponseWriter, r *http.Request) {
	if !s.guard(w, r) {
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	var body struct {
		Target    string `json:"target"`
		Direction string `json:"direction"`
		Duration  string `json:"duration"`
		Reason    string `json:"reason"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid JSON"})
		return
	}
	pref, err := netip.ParsePrefix(strings.TrimSpace(body.Target))
	if err != nil {
		a, aerr := netip.ParseAddr(strings.TrimSpace(body.Target))
		if aerr != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid target IP/CIDR"})
			return
		}
		u := a.Unmap()
		pref = netip.PrefixFrom(u, u.BitLen())
	}
	dur := time.Hour
	if body.Duration != "" {
		d, err := time.ParseDuration(body.Duration)
		if err != nil || d < 0 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid duration"})
			return
		}
		dur = d
	}
	resp := s.handler.Handle(r.Context(), ipc.Request{
		ID: "ui-ban",
		Op: "apply_ban",
		Ban: &protocol.BanRequest{
			Target:    pref,
			Direction: protocol.Direction(body.Direction),
			Duration:  dur,
			Reason:    body.Reason,
			Source:    "ui",
		},
	})
	code := http.StatusOK
	if !resp.OK {
		code = http.StatusForbidden
	}
	writeJSON(w, code, resp)
}

func (s *Server) handleUnban(w http.ResponseWriter, r *http.Request) {
	if !s.guard(w, r) {
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	target := strings.TrimSpace(r.URL.Query().Get("target"))
	resp := s.handler.Handle(r.Context(), ipc.Request{ID: "ui-unban", Op: "remove_ban", Target: target})
	code := http.StatusOK
	if !resp.OK {
		code = http.StatusBadRequest
	}
	writeJSON(w, code, resp)
}

func (s *Server) handleConfirm(w http.ResponseWriter, r *http.Request) {
	if !s.guard(w, r) {
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	resp := s.handler.Handle(r.Context(), ipc.Request{ID: "ui-confirm", Op: "confirm_policy", Target: id})
	code := http.StatusOK
	if !resp.OK {
		code = http.StatusBadRequest
	}
	writeJSON(w, code, resp)
}
