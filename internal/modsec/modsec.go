package modsec

import (
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/openserverfirewall/osfw/pkg/protocol"
)

var (
	reModSecErrIP = regexp.MustCompile(`\[client\s+([^\s\]]+)\]`)
	reModSecErrID = regexp.MustCompile(`\[id\s+"(\d+)"\]`)
)

// AuditEvent represents a parsed ModSecurity v2/v3 or OWASP CRS audit event.
type AuditEvent struct {
	ClientIP     netip.Addr
	RuleID       string
	Category     string // "SQLi" | "XSS" | "LFI" | "RCE" | "Scanner" | "Protocol" | "Other"
	URI          string
	Action       string // "deny" | "drop" | "detect" | ...
	AnomalyScore int
	Message      string
	Timestamp    time.Time
}

// RuleCategory maps OWASP Core Rule Set (CRS) numeric ID prefixes to readable attack classes.
func RuleCategory(ruleID string) string {
	id := strings.TrimSpace(ruleID)
	switch {
	case strings.HasPrefix(id, "942"):
		return "SQLi"
	case strings.HasPrefix(id, "941"):
		return "XSS"
	case strings.HasPrefix(id, "930"), strings.HasPrefix(id, "931"):
		return "LFI/RFI"
	case strings.HasPrefix(id, "932"), strings.HasPrefix(id, "933"):
		return "RCE"
	case strings.HasPrefix(id, "913"):
		return "Scanner"
	case strings.HasPrefix(id, "920"), strings.HasPrefix(id, "921"):
		return "Protocol"
	default:
		return "Other"
	}
}

// ParseJSONAuditLine parses a ModSecurity v3 / Coraza JSON audit log entry (`transaction` envelope).
func ParseJSONAuditLine(line string, now time.Time) (AuditEvent, bool) {
	var rec struct {
		Transaction struct {
			ClientIP string `json:"client_ip"`
			Request  struct {
				URI string `json:"uri"`
			} `json:"request"`
			Response struct {
				HTTPCode int `json:"http_code"`
			} `json:"response"`
			Messages []struct {
				Message string `json:"message"`
				Details struct {
					RuleID string   `json:"ruleId"`
					Tags   []string `json:"tags"`
				} `json:"details"`
			} `json:"messages"`
		} `json:"transaction"`
	}
	if err := json.Unmarshal([]byte(line), &rec); err != nil {
		return AuditEvent{}, false
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(rec.Transaction.ClientIP))
	if err != nil {
		return AuditEvent{}, false
	}
	ip = ip.Unmap()
	if len(rec.Transaction.Messages) == 0 {
		return AuditEvent{}, false
	}
	msg := rec.Transaction.Messages[0]
	action := "detect"
	if rec.Transaction.Response.HTTPCode == 403 || rec.Transaction.Response.HTTPCode == 406 {
		action = "deny"
	}
	return AuditEvent{
		ClientIP:     ip,
		RuleID:       msg.Details.RuleID,
		Category:     RuleCategory(msg.Details.RuleID),
		URI:          rec.Transaction.Request.URI,
		Action:       action,
		AnomalyScore: len(rec.Transaction.Messages) * 5,
		Message:      msg.Message,
		Timestamp:    now,
	}, true
}

// ToSecurityEvent converts a blocking AuditEvent into a normalized TrustWall SecurityEvent.
func (a AuditEvent) ToSecurityEvent() protocol.SecurityEvent {
	sev := 25
	if a.Category == "SQLi" || a.Category == "RCE" || a.Category == "LFI/RFI" {
		sev = 35
	}
	return protocol.SecurityEvent{
		SourceIP:  a.ClientIP,
		Service:   "modsecurity",
		EventType: "waf_block",
		Severity:  sev,
		RawLine:   a.Message,
		Timestamp: a.Timestamp,
		Fields: map[string]string{
			"rule_id":  a.RuleID,
			"category": a.Category,
			"uri":      a.URI,
			"action":   a.Action,
		},
	}
}

// RuleTuningSuggestion recommends a targeted CRS exclusion when one rule causes broad false positives.
type RuleTuningSuggestion struct {
	RuleID     string `json:"rule_id"`
	Category   string `json:"category"`
	Hits       int    `json:"hits"`
	UniqueIPs  int    `json:"unique_ips"`
	Snippet    string `json:"snippet"`
}

// SuggestExclusions flags noisy CRS rules firing across >= minUniqueIPs distinct visitors.
func SuggestExclusions(events []AuditEvent, minUniqueIPs int) []RuleTuningSuggestion {
	if minUniqueIPs <= 0 {
		minUniqueIPs = 10
	}
	type agg struct {
		hits int
		ips  map[netip.Addr]struct{}
	}
	byRule := make(map[string]*agg)
	for _, ev := range events {
		if ev.RuleID == "" {
			continue
		}
		a := byRule[ev.RuleID]
		if a == nil {
			a = &agg{ips: make(map[netip.Addr]struct{})}
			byRule[ev.RuleID] = a
		}
		a.hits++
		a.ips[ev.ClientIP] = struct{}{}
	}
	var out []RuleTuningSuggestion
	for rid, a := range byRule {
		if len(a.ips) >= minUniqueIPs {
			out = append(out, RuleTuningSuggestion{
				RuleID:    rid,
				Category:  RuleCategory(rid),
				Hits:      a.hits,
				UniqueIPs: len(a.ips),
				Snippet:   "SecRuleRemoveById " + rid + "  # review false positives before enabling",
			})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].UniqueIPs > out[j].UniqueIPs })
	return out
}

// Status reports detected ModSecurity / OWASP CRS configuration state on the host.
type Status struct {
	Installed   bool   `json:"installed"`
	ConfigPath  string `json:"config_path,omitempty"`
	RuleEngine  string `json:"rule_engine,omitempty"` // "On" | "DetectionOnly" | "Off" | "unknown"
	CRSDetected bool   `json:"crs_detected"`
}

var reRuleEngine = regexp.MustCompile(`(?im)^\s*SecRuleEngine\s+(On|DetectionOnly|Off)\b`)

// DetectStatus inspects standard Linux ModSecurity & CRS paths (read-only).
func DetectStatus() Status {
	cfgPaths := []string{
		"/etc/modsecurity/modsecurity.conf",
		"/etc/httpd/conf.d/mod_security.conf",
		"/etc/nginx/modsec/modsecurity.conf",
		"/etc/apache2/mods-enabled/security2.conf",
	}
	crsPaths := []string{
		"/usr/share/modsecurity-crs",
		"/etc/modsecurity/crs",
		"/etc/httpd/modsecurity.d/owasp-crs",
	}
	var st Status
	for _, p := range cfgPaths {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		st.Installed = true
		st.ConfigPath = p
		st.RuleEngine = "unknown"
		if m := reRuleEngine.FindStringSubmatch(string(b)); len(m) == 2 {
			st.RuleEngine = m[1]
		}
		break
	}
	for _, cp := range crsPaths {
		if fi, err := os.Stat(cp); err == nil && fi.IsDir() {
			st.CRSDetected = true
			break
		}
	}
	return st
}

// ParseErrorLine extracts client IP and rule ID from a classic Apache ModSecurity error line.
func ParseErrorLine(line string, now time.Time) (AuditEvent, bool) {
	if !strings.Contains(strings.ToLower(line), "modsecurity:") {
		return AuditEvent{}, false
	}
	mip := reModSecErrIP.FindStringSubmatch(line)
	if len(mip) != 2 {
		return AuditEvent{}, false
	}
	rawIP := strings.TrimSpace(mip[1])
	if h, _, err := net.SplitHostPort(rawIP); err == nil {
		rawIP = h
	}
	ip, err := netip.ParseAddr(strings.Trim(rawIP, "[]"))
	if err != nil {
		return AuditEvent{}, false
	}
	rid := ""
	if mid := reModSecErrID.FindStringSubmatch(line); len(mid) == 2 {
		rid = mid[1]
	}
	action := "detect"
	lower := strings.ToLower(line)
	if strings.Contains(lower, "access denied") || strings.Contains(lower, "code 403") {
		action = "deny"
	}
	// Keep score numeric even when CRS emits id.
	score := 5
	if rid != "" {
		if n, err := strconv.Atoi(rid); err == nil && n >= 930000 && n <= 949999 {
			score = 10
		}
	}
	return AuditEvent{
		ClientIP:     ip.Unmap(),
		RuleID:       rid,
		Category:     RuleCategory(rid),
		Action:       action,
		AnomalyScore: score,
		Message:      line,
		Timestamp:    now,
	}, true
}
