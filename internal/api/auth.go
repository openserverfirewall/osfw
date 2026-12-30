package api

import (
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// Scope restricts what REST and MCP operations a Bearer token may perform.
type Scope string

const (
	ScopeRead  Scope = "read"
	ScopeBan   Scope = "ban"
	ScopeAdmin Scope = "admin"
)

// TokenEntry stores a SHA-256 hex digest (never plaintext) and its granted scopes.
type TokenEntry struct {
	Name      string  `json:"name"`
	SHA256Hex string  `json:"sha256"`
	Scopes    []Scope `json:"scopes"`
}

func (t TokenEntry) HasScope(want Scope) bool {
	for _, s := range t.Scopes {
		if s == want {
			return true
		}
	}
	return false
}

// Config configures the optional TLS 1.3+ IP-locked REST + MCP server.
type Config struct {
	Enabled     bool
	Listen      string
	TLSCertFile string
	TLSKeyFile  string
	AllowedIPs  []netip.Prefix
	Tokens      []TokenEntry
}

func parsePeerIP(remoteAddr string) (netip.Addr, bool) {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	a, err := netip.ParseAddr(strings.TrimSpace(host))
	if err != nil {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}

func (s *Server) isAllowedPeer(r *http.Request) bool {
	// Strictly inspect direct TCP socket peer IP; X-Forwarded-For is NEVER trusted for API auth.
	peer, ok := parsePeerIP(r.RemoteAddr)
	if !ok {
		return false
	}
	for _, pref := range s.cfg.AllowedIPs {
		if pref.Contains(peer) {
			return true
		}
	}
	return false
}

func (s *Server) authenticateToken(r *http.Request) (TokenEntry, bool) {
	hdr := r.Header.Get("Authorization")
	if !strings.HasPrefix(hdr, "Bearer ") {
		return TokenEntry{}, false
	}
	tok := strings.TrimSpace(strings.TrimPrefix(hdr, "Bearer "))
	if tok == "" {
		return TokenEntry{}, false
	}
	sum := sha256.Sum256([]byte(tok))
	gotHex := hex.EncodeToString(sum[:])

	// Evaluate all entries with constant-time comparison to avoid early-exit timing leaks.
	matched := false
	var entry TokenEntry
	for _, cand := range s.cfg.Tokens {
		want := strings.ToLower(strings.TrimSpace(cand.SHA256Hex))
		if len(want) == 64 && subtle.ConstantTimeCompare([]byte(gotHex), []byte(want)) == 1 {
			matched = true
			entry = cand
		}
	}
	return entry, matched
}

// TLSConfig enforces TLS 1.3 minimum for the remote management API/MCP server.
func (s *Server) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
	}
}
