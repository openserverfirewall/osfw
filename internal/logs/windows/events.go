package winlogs

import (
	"encoding/xml"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/openserverfirewall/osfw/pkg/protocol"
)

type winEventXML struct {
	System struct {
		EventID int `xml:"EventID"`
	} `xml:"System"`
	EventData struct {
		Data []struct {
			Name  string `xml:"Name,attr"`
			Value string `xml:",chardata"`
		} `xml:"Data"`
	} `xml:"EventData"`
	UserData struct {
		EventXML struct {
			Param1 string `xml:"Param1"`
			Param2 string `xml:"Param2"`
			Param3 string `xml:"Param3"`
		} `xml:"EventXML"`
	} `xml:"UserData"`
}

func parseClientIP(raw string) (netip.Addr, bool) {
	s := strings.TrimSpace(raw)
	if s == "" || s == "-" || strings.EqualFold(s, "LOCAL") {
		return netip.Addr{}, false
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	u := a.Unmap()
	if u.IsLoopback() || u.IsUnspecified() {
		return netip.Addr{}, false
	}
	return u, true
}

// ParseEventXML parses Windows Security (4625, 4740, 4771) and RDP Operational (1149) XML events.
func ParseEventXML(xmlData []byte, now time.Time) (protocol.SecurityEvent, bool) {
	var ev winEventXML
	if err := xml.Unmarshal(xmlData, &ev); err != nil {
		return protocol.SecurityEvent{}, false
	}
	fields := make(map[string]string, len(ev.EventData.Data))
	for _, d := range ev.EventData.Data {
		fields[d.Name] = strings.TrimSpace(d.Value)
	}

	switch ev.System.EventID {
	case 4625:
		ip, ok := parseClientIP(fields["IpAddress"])
		if !ok {
			return protocol.SecurityEvent{}, false
		}
		svc := "win_auth"
		switch fields["LogonType"] {
		case "10":
			svc = "rdp"
		case "3":
			svc = "smb_winrm"
		}
		return protocol.SecurityEvent{
			SourceIP:  ip,
			Service:   svc,
			EventType: "login_failure",
			Severity:  20,
			RawLine:   string(xmlData),
			Timestamp: now,
			Fields:    map[string]string{"event_id": "4625", "logon_type": fields["LogonType"]},
		}, true
	case 1149:
		// TerminalServices-RemoteConnectionManager/Operational (captures real RDP IP even with NLA)
		ip, ok := parseClientIP(ev.UserData.EventXML.Param3)
		if !ok {
			return protocol.SecurityEvent{}, false
		}
		return protocol.SecurityEvent{
			SourceIP:  ip,
			Service:   "rdp",
			EventType: "rdp_auth_attempt",
			Severity:  15,
			RawLine:   string(xmlData),
			Timestamp: now,
			Fields:    map[string]string{"event_id": "1149", "user": strings.TrimSpace(ev.UserData.EventXML.Param1)},
		}, true
	case 4740:
		// Security 4740 typically stores the caller computer NetBIOS name in TargetDomainName, not an IP.
		ip, ok := parseClientIP(fields["IpAddress"])
		if !ok {
			return protocol.SecurityEvent{}, false
		}
		return protocol.SecurityEvent{
			SourceIP:  ip,
			Service:   "active_directory",
			EventType: "account_lockout",
			Severity:  30,
			RawLine:   string(xmlData),
			Timestamp: now,
			Fields:    map[string]string{"event_id": "4740", "caller_host": fields["TargetDomainName"]},
		}, true
	case 4771:
		ip, ok := parseClientIP(fields["IpAddress"])
		if !ok {
			return protocol.SecurityEvent{}, false
		}
		return protocol.SecurityEvent{
			SourceIP:  ip,
			Service:   "kerberos",
			EventType: "preauth_failure",
			Severity:  20,
			RawLine:   string(xmlData),
			Timestamp: now,
			Fields:    map[string]string{"event_id": "4771"},
		}, true
	default:
		return protocol.SecurityEvent{}, false
	}
}

// ParseIISHeader maps IIS W3C `#Fields:` header column names to 0-based indices.
func ParseIISHeader(line string) map[string]int {
	line = strings.TrimSpace(line)
	if !strings.HasPrefix(line, "#Fields:") {
		return nil
	}
	cols := strings.Fields(strings.TrimPrefix(line, "#Fields:"))
	if len(cols) == 0 {
		return nil
	}
	out := make(map[string]int, len(cols))
	for i, c := range cols {
		out[strings.ToLower(c)] = i
	}
	return out
}

func isTrustedProxy(addr netip.Addr, trusted []netip.Prefix) bool {
	u := addr.Unmap()
	for _, p := range trusted {
		if p.Contains(u) {
			return true
		}
	}
	return false
}

func extractXFF(peer netip.Addr, xff string, trusted []netip.Prefix) netip.Addr {
	if xff == "" || xff == "-" || !isTrustedProxy(peer, trusted) {
		return peer
	}
	parts := strings.Split(xff, ",")
	for i := len(parts) - 1; i >= 0; i-- {
		a, ok := parseClientIP(parts[i])
		if !ok {
			continue
		}
		if !isTrustedProxy(a, trusted) {
			return a
		}
	}
	return peer
}

// ParseIISLineWithFields parses an IIS W3C line using dynamic `#Fields:` column indices
// and honors trustedProxies when `X-Forwarded-For` is present.
func ParseIISLineWithFields(line string, fields map[string]int, trustedProxies []netip.Prefix, now time.Time) (protocol.SecurityEvent, bool) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") || len(fields) == 0 {
		return protocol.SecurityEvent{}, false
	}
	parts := strings.Fields(line)
	ipIdx, okIP := fields["c-ip"]
	stIdx, okSt := fields["sc-status"]
	if !okIP || !okSt || ipIdx >= len(parts) || stIdx >= len(parts) {
		return protocol.SecurityEvent{}, false
	}
	peer, ok := parseClientIP(parts[ipIdx])
	if !ok {
		return protocol.SecurityEvent{}, false
	}
	realIP := peer
	if xIdx, okX := fields["x-forwarded-for"]; okX && xIdx < len(parts) {
		realIP = extractXFF(peer, parts[xIdx], trustedProxies)
	}
	status, err := strconv.Atoi(parts[stIdx])
	if err != nil {
		return protocol.SecurityEvent{}, false
	}
	switch status {
	case 401, 403, 429:
		uri := ""
		if uIdx, okU := fields["cs-uri-stem"]; okU && uIdx < len(parts) {
			uri = parts[uIdx]
		}
		return protocol.SecurityEvent{
			SourceIP:  realIP,
			Service:   "httpd",
			EventType: "iis_probe",
			Severity:  15,
			RawLine:   line,
			Timestamp: now,
			Fields:    map[string]string{"uri": uri, "status": strconv.Itoa(status)},
		}, true
	default:
		return protocol.SecurityEvent{}, false
	}
}

// ParseIISLine parses standard IIS W3C log lines (default 15-field layout),
// emitting events only for abusive HTTP status codes (401, 403, 429).
func ParseIISLine(line string, _ []netip.Prefix, now time.Time) (protocol.SecurityEvent, bool) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return protocol.SecurityEvent{}, false
	}
	parts := strings.Fields(line)
	if len(parts) < 12 {
		return protocol.SecurityEvent{}, false
	}
	ip, ok := parseClientIP(parts[8])
	if !ok {
		return protocol.SecurityEvent{}, false
	}
	status, err := strconv.Atoi(parts[11])
	if err != nil {
		return protocol.SecurityEvent{}, false
	}
	switch status {
	case 401, 403, 429:
		return protocol.SecurityEvent{
			SourceIP:  ip,
			Service:   "httpd",
			EventType: "iis_probe",
			Severity:  15,
			RawLine:   line,
			Timestamp: now,
			Fields:    map[string]string{"uri": parts[4], "status": strconv.Itoa(status)},
		}, true
	default:
		return protocol.SecurityEvent{}, false
	}
}
