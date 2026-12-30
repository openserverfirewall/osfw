package linuxlogs

import (
	"encoding/json"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/openserverfirewall/osfw/pkg/protocol"
)

var (
	reSSH       = regexp.MustCompile(`(?i)(?:sshd|sshd-session)\[\d+\]:\s+(?:Failed password|Invalid user|Did not receive identification string|Connection closed by authenticating user).*?from\s+([0-9a-fA-F.:]+)\s+port\s+\d+`)
	reDA        = regexp.MustCompile(`(?i)Failed Login Attempt:\s+\S+\s+([0-9a-fA-F.:]+)`)
	reDAAlt     = regexp.MustCompile(`(?i)'([0-9a-fA-F.:]+)'\s+\d+\s+failed login attempts`)
	reCPanel    = regexp.MustCompile(`(?i)FAILED LOGIN\s+\S+:\s+ip=([0-9a-fA-F.:]+)`)
	rePlesk     = regexp.MustCompile(`(?i)Failed login attempt from IP\s+([0-9a-fA-F.:]+)`)
	reMailTail  = regexp.MustCompile(`(?i)(?:rip=([0-9a-fA-F.:]+)|from=([0-9a-fA-F.:]+)|\[([0-9a-fA-F.:]+)\](?:\s*:\s*535|\s|$))`)
	reModSecIP  = regexp.MustCompile(`(?i)\[client\s+([^\s\]]+)\]`)
	reHTTP      = regexp.MustCompile(`^([0-9a-fA-F.:]+)\s+\S+\s+\S+\s+\[[^\]]+\]\s+"([^"]+)"\s+(\d{3})`)
)

// Parser converts heterogeneous Linux server log lines into normalized SecurityEvents.
type Parser struct {
	trustedProxies []netip.Prefix
}

func NewParser(trustedProxies []netip.Prefix) *Parser {
	cp := make([]netip.Prefix, 0, len(trustedProxies))
	for _, p := range trustedProxies {
		if m, err := protocol.CanonicalPrefix(p); err == nil {
			cp = append(cp, m)
		}
	}
	return &Parser{trustedProxies: cp}
}

func isTrusted(addr netip.Addr, trusted []netip.Prefix) bool {
	u := addr.Unmap()
	for _, p := range trusted {
		if p.Contains(u) {
			return true
		}
	}
	return false
}

// ExtractClientIP extracts the real client IP from X-Forwarded-For ONLY when directPeer
// belongs to trusted proxy CIDRs. Otherwise directPeer is returned unchanged.
func ExtractClientIP(directPeer netip.Addr, xffHeader string, trusted []netip.Prefix) netip.Addr {
	if !directPeer.IsValid() {
		return netip.Addr{}
	}
	peer := directPeer.Unmap()
	if xffHeader == "" || !isTrusted(peer, trusted) {
		return peer
	}
	parts := strings.Split(xffHeader, ",")
	for i := len(parts) - 1; i >= 0; i-- {
		candStr := strings.TrimSpace(parts[i])
		cand, err := netip.ParseAddr(candStr)
		if err != nil {
			continue
		}
		cand = cand.Unmap()
		if !isTrusted(cand, trusted) {
			return cand
		}
	}
	return peer
}

func parseAddr(s string) (netip.Addr, bool) {
	t := strings.TrimSpace(s)
	if h, _, err := net.SplitHostPort(t); err == nil {
		t = h
	}
	a, err := netip.ParseAddr(strings.Trim(t, "[]"))
	if err != nil {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}

// ParseLine parses a single line for serviceHint into a normalized SecurityEvent.
func (p *Parser) ParseLine(serviceHint, line string, now time.Time) (protocol.SecurityEvent, bool) {
	svc := strings.ToLower(strings.TrimSpace(serviceHint))
	switch svc {
	case "sshd", "ssh":
		if m := reSSH.FindStringSubmatch(line); len(m) == 2 {
			if ip, ok := parseAddr(m[1]); ok {
				return protocol.SecurityEvent{SourceIP: ip, Service: "sshd", EventType: "login_failure", Severity: 20, RawLine: line, Timestamp: now}, true
			}
		}
	case "directadmin", "da":
		if m := reDA.FindStringSubmatch(line); len(m) == 2 {
			if ip, ok := parseAddr(m[1]); ok {
				return protocol.SecurityEvent{SourceIP: ip, Service: "directadmin", EventType: "login_failure", Severity: 25, RawLine: line, Timestamp: now}, true
			}
		}
		if m := reDAAlt.FindStringSubmatch(line); len(m) == 2 {
			if ip, ok := parseAddr(m[1]); ok {
				return protocol.SecurityEvent{SourceIP: ip, Service: "directadmin", EventType: "login_failure", Severity: 25, RawLine: line, Timestamp: now}, true
			}
		}
	case "plesk":
		if m := rePlesk.FindStringSubmatch(line); len(m) == 2 {
			if ip, ok := parseAddr(m[1]); ok {
				return protocol.SecurityEvent{SourceIP: ip, Service: "plesk", EventType: "login_failure", Severity: 25, RawLine: line, Timestamp: now}, true
			}
		}
	case "coraza":
		var rec struct {
			ClientIP string `json:"client_ip"`
			RuleID   string `json:"rule_id"`
			Action   string `json:"action"`
		}
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			return protocol.SecurityEvent{}, false
		}
		act := strings.ToLower(strings.TrimSpace(rec.Action))
		if act != "" && act != "deny" && act != "drop" && act != "block" && act != "reject" && act != "redirect" {
			return protocol.SecurityEvent{}, false
		}
		if ip, ok := parseAddr(rec.ClientIP); ok {
			return protocol.SecurityEvent{
				SourceIP:  ip,
				Service:   "coraza",
				EventType: "waf_block",
				Severity:  30,
				RawLine:   line,
				Timestamp: now,
				Fields:    map[string]string{"rule_id": rec.RuleID, "action": rec.Action},
			}, true
		}
	case "json_ja4":
		var rec struct {
			RemoteAddr string `json:"remote_addr"`
			ClientIP   string `json:"client_ip"`
			XFF        string `json:"x_forwarded_for"`
			Status     int    `json:"status"`
			URI        string `json:"uri"`
			JA4        string `json:"ja4"`
		}
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			return protocol.SecurityEvent{}, false
		}
		switch rec.Status {
		case 401, 403, 429:
		default:
			return protocol.SecurityEvent{}, false
		}
		rawPeer := rec.RemoteAddr
		if rawPeer == "" {
			rawPeer = rec.ClientIP
		}
		peer, ok := parseAddr(rawPeer)
		if !ok {
			return protocol.SecurityEvent{}, false
		}
		realIP := ExtractClientIP(peer, rec.XFF, p.trustedProxies)
		f := map[string]string{"uri": rec.URI}
		if rec.JA4 != "" {
			f["ja4"] = rec.JA4
		}
		return protocol.SecurityEvent{
			SourceIP:  realIP,
			Service:   "httpd",
			EventType: "http_probe",
			Severity:  15,
			RawLine:   line,
			Timestamp: now,
			Fields:    f,
		}, true
	case "cpanel":
		if m := reCPanel.FindStringSubmatch(line); len(m) == 2 {
			if ip, ok := parseAddr(m[1]); ok {
				return protocol.SecurityEvent{SourceIP: ip, Service: "cpanel", EventType: "login_failure", Severity: 25, RawLine: line, Timestamp: now}, true
			}
		}
	case "mail", "exim", "dovecot", "postfix":
		lower := strings.ToLower(line)
		if !strings.Contains(lower, "failed") {
			return protocol.SecurityEvent{}, false
		}
		// Pick the LAST matching IP token so attacker-controlled hostnames like `(fake[1.2.3.4]) [real]` don't spoof.
		matches := reMailTail.FindAllStringSubmatch(line, -1)
		for i := len(matches) - 1; i >= 0; i-- {
			for g := 1; g < len(matches[i]); g++ {
				if matches[i][g] != "" {
					if ip, ok := parseAddr(matches[i][g]); ok {
						return protocol.SecurityEvent{SourceIP: ip, Service: "mail", EventType: "auth_failure", Severity: 20, RawLine: line, Timestamp: now}, true
					}
				}
			}
		}
	case "modsecurity", "waf":
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "{") {
			var rec struct {
				Transaction struct {
					ClientIP string `json:"client_ip"`
					Response struct {
						HTTPCode int `json:"http_code"`
					} `json:"response"`
					Messages []struct {
						Details struct {
							RuleID string `json:"ruleId"`
						} `json:"details"`
					} `json:"messages"`
				} `json:"transaction"`
			}
			if err := json.Unmarshal([]byte(trim), &rec); err == nil && len(rec.Transaction.Messages) > 0 {
				if rec.Transaction.Response.HTTPCode == 403 || rec.Transaction.Response.HTTPCode == 406 {
					if ip, ok := parseAddr(rec.Transaction.ClientIP); ok {
						return protocol.SecurityEvent{
							SourceIP:  ip,
							Service:   "modsecurity",
							EventType: "waf_block",
							Severity:  30,
							RawLine:   line,
							Timestamp: now,
							Fields:    map[string]string{"rule_id": rec.Transaction.Messages[0].Details.RuleID},
						}, true
					}
				}
			}
			return protocol.SecurityEvent{}, false
		}
		if !strings.Contains(strings.ToLower(line), "modsecurity:") {
			return protocol.SecurityEvent{}, false
		}
		matches := reModSecIP.FindAllStringSubmatch(line, -1)
		if len(matches) > 0 {
			last := matches[len(matches)-1]
			if ip, ok := parseAddr(last[1]); ok {
				return protocol.SecurityEvent{SourceIP: ip, Service: "modsecurity", EventType: "waf_block", Severity: 30, RawLine: line, Timestamp: now}, true
			}
		}
	case "httpd", "nginx", "apache":
		if m := reHTTP.FindStringSubmatch(line); len(m) == 4 {
			if ip, ok := parseAddr(m[1]); ok {
				sev := 0
				switch m[3] {
				case "401", "403", "429":
					sev = 10
				default:
					return protocol.SecurityEvent{}, false
				}
				return protocol.SecurityEvent{SourceIP: ip, Service: "httpd", EventType: "http_probe", Severity: sev, RawLine: line, Timestamp: now}, true
			}
		}
	case "k8s_json", "k8s":
		var rec struct {
			RemoteAddr string `json:"remote_addr"`
			XFF        string `json:"x_forwarded_for"`
			Status     int    `json:"status"`
			URI        string `json:"uri"`
		}
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			return protocol.SecurityEvent{}, false
		}
		sev := 0
		switch rec.Status {
		case 401, 403, 429:
			sev = 20
		default:
			return protocol.SecurityEvent{}, false
		}
		peer, ok := parseAddr(rec.RemoteAddr)
		if !ok {
			return protocol.SecurityEvent{}, false
		}
		realIP := ExtractClientIP(peer, rec.XFF, p.trustedProxies)
		return protocol.SecurityEvent{
			SourceIP:  realIP,
			Service:   "httpd",
			EventType: "k8s_ingress",
			Severity:  sev,
			RawLine:   line,
			Timestamp: now,
			Fields:    map[string]string{"uri": rec.URI},
		}, true
	}
	return protocol.SecurityEvent{}, false
}
