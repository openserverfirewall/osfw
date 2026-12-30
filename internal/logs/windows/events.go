package winlogs

import (
	"encoding/xml"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/nlksoft/nlkfw/pkg/protocol"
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
