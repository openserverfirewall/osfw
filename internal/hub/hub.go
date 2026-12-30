package hub

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

// NodeHeartbeat reports one managed OSFW node's posture and active counts.
type NodeHeartbeat struct {
	NodeID       string    `json:"node_id"`
	Hostname     string    `json:"hostname"`
	OS           string    `json:"os"`
	Version      string    `json:"version"`
	ScorePercent int       `json:"score_percent"`
	Grade        string    `json:"grade"`
	ActiveBans   int       `json:"active_bans"`
	CriticalCVEs int       `json:"critical_cves"`
	Mode         string    `json:"mode"`
	DryRun       bool      `json:"dry_run"`
	LastSeen     time.Time `json:"last_seen"`
}

// BanSuggestion represents an advisory threat share; receiving nodes MUST still run WhitelistGuard locally.
type BanSuggestion struct {
	Target     string    `json:"target"`
	Reason     string    `json:"reason"`
	SourceNode string    `json:"source_node"`
	CreatedAt  time.Time `json:"created_at"`
}

// Config configures the lightweight OSFW Fleet Hub server.
type Config struct {
	TokenSHA256 string // required 64-hex SHA-256 of bearer token
	StaleAfter  time.Duration
}

// Server aggregates read-only posture heartbeats and advisory ban suggestions across nodes.
type Server struct {
	cfg         Config
	mu          sync.RWMutex
	nodes       map[string]NodeHeartbeat
	suggestions []BanSuggestion
}

// NewServer constructs a Fleet Hub instance.
func NewServer(cfg Config) *Server {
	if cfg.StaleAfter <= 0 {
		cfg.StaleAfter = 5 * time.Minute
	}
	return &Server{
		cfg:   cfg,
		nodes: make(map[string]NodeHeartbeat),
	}
}

func (s *Server) authorized(r *http.Request) bool {
	want := strings.ToLower(strings.TrimSpace(s.cfg.TokenSHA256))
	if len(want) != 64 {
		return false
	}
	tok := strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
	if tok == "" {
		return false
	}
	sum := sha256.Sum256([]byte(tok))
	got := hex.EncodeToString(sum[:])
	return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/hub/v1/heartbeat", s.handleHeartbeat)
	mux.HandleFunc("/hub/v1/nodes", s.handleNodes)
	mux.HandleFunc("/hub/v1/summary", s.handleSummary)
	mux.HandleFunc("/hub/v1/bans/suggest", s.handleSuggest)
	return mux
}

func (s *Server) handleHeartbeat(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(r) {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	var hb NodeHeartbeat
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	if err := dec.Decode(&hb); err != nil || strings.TrimSpace(hb.NodeID) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "valid node_id heartbeat required"})
		return
	}
	hb.NodeID = strings.TrimSpace(hb.NodeID)
	hb.LastSeen = time.Now().UTC()
	s.mu.Lock()
	s.nodes[hb.NodeID] = hb
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "node_id": hb.NodeID})
}

func (s *Server) handleNodes(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(r) {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
		return
	}
	s.mu.RLock()
	list := make([]NodeHeartbeat, 0, len(s.nodes))
	for _, n := range s.nodes {
		list = append(list, n)
	}
	s.mu.RUnlock()
	sort.Slice(list, func(i, j int) bool { return list[i].NodeID < list[j].NodeID })
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "nodes": list})
}

func (s *Server) handleSummary(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(r) {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
		return
	}
	cutoff := time.Now().UTC().Add(-s.cfg.StaleAfter)
	var total, online, totalBans, totalCrit, scoreSum int
	s.mu.RLock()
	for _, n := range s.nodes {
		total++
		if n.LastSeen.After(cutoff) {
			online++
		}
		totalBans += n.ActiveBans
		totalCrit += n.CriticalCVEs
		scoreSum += n.ScorePercent
	}
	suggCount := len(s.suggestions)
	s.mu.RUnlock()
	avg := 0
	if total > 0 {
		avg = scoreSum / total
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":               true,
		"total_nodes":      total,
		"online_nodes":     online,
		"stale_nodes":      total - online,
		"avg_score":        avg,
		"total_bans":       totalBans,
		"total_crit_cves":  totalCrit,
		"ban_suggestions":  suggCount,
	})
}

func (s *Server) handleSuggest(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(r) {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		s.mu.RLock()
		cp := append([]BanSuggestion(nil), s.suggestions...)
		s.mu.RUnlock()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "suggestions": cp})
	case http.MethodPost:
		var sg BanSuggestion
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
		if err := dec.Decode(&sg); err != nil || strings.TrimSpace(sg.Target) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "target required"})
			return
		}
		sg.Target = strings.TrimSpace(sg.Target)
		sg.CreatedAt = time.Now().UTC()
		s.mu.Lock()
		if len(s.suggestions) >= 500 {
			s.suggestions = s.suggestions[1:]
		}
		s.suggestions = append(s.suggestions, sg)
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "advisory_only": true})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
	}
}
