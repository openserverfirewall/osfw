package policy

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// ImportReport captures the converted Policy plus transparency on mapped/unsupported directives.
type ImportReport struct {
	Policy       Policy   `json:"policy"`
	Mapped       []string `json:"mapped"`
	Warnings     []string `json:"warnings,omitempty"`
	ManualReview []string `json:"manual_review,omitempty"`
}

func cleanContent(raw []byte) string {
	s := string(raw)
	s = strings.TrimPrefix(s, "\xef\xbb\xbf") // strip UTF-8 BOM
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	return s
}

func stripInlineComment(line string) string {
	inQuote := false
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case '"':
			inQuote = !inQuote
		case '#':
			if !inQuote {
				return strings.TrimSpace(line[:i])
			}
		}
	}
	return strings.TrimSpace(line)
}

func parsePortList(val string) ([]int, error) {
	var out []int
	seen := make(map[int]bool)
	val = strings.TrimSpace(val)
	if val == "" {
		return out, nil
	}
	for _, tok := range strings.Split(val, ",") {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		if strings.Contains(tok, ":") {
			parts := strings.SplitN(tok, ":", 2)
			start, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
			end, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
			if err1 != nil || err2 != nil || start < 1 || end > 65535 || start > end {
				return nil, fmt.Errorf("invalid port range %q", tok)
			}
			for p := start; p <= end; p++ {
				if !seen[p] {
					seen[p] = true
					out = append(out, p)
				}
			}
		} else {
			p, err := strconv.Atoi(tok)
			if err != nil || p < 1 || p > 65535 {
				return nil, fmt.Errorf("invalid port %q", tok)
			}
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	return out, nil
}

func parseCSFTargetLine(line string) (string, bool) {
	line = stripInlineComment(line)
	if line == "" {
		return "", false
	}
	// Handle pipe syntax e.g. tcp|in|d=22|s=198.51.100.10 (always prefer s= over d=).
	if strings.Contains(line, "|") {
		var destCandidate string
		for _, part := range strings.Split(line, "|") {
			part = strings.TrimSpace(part)
			if strings.HasPrefix(part, "s=") {
				return strings.TrimPrefix(part, "s="), true
			}
			if strings.HasPrefix(part, "d=") {
				cand := strings.TrimPrefix(part, "d=")
				if _, err := netip.ParseAddr(cand); err == nil {
					destCandidate = cand
				} else if _, err := netip.ParsePrefix(cand); err == nil {
					destCandidate = cand
				}
			}
		}
		if destCandidate != "" {
			return destCandidate, true
		}
		return "", false
	}
	return line, true
}

func parseCountries(val string) []string {
	var out []string
	for _, tok := range strings.Split(val, ",") {
		c := strings.ToUpper(strings.TrimSpace(tok))
		if c != "" && !slices.Contains(out, c) {
			out = append(out, c)
		}
	}
	return out
}

// ImportCSF performs a clean-room conversion of CSF config files into a safe DryRun Policy.
func ImportCSF(csfDir string) (*ImportReport, error) {
	confPath := filepath.Join(csfDir, "csf.conf")
	raw, err := os.ReadFile(confPath)
	if err != nil {
		return nil, fmt.Errorf("read csf.conf: %w", err)
	}

	p := DefaultPolicy()
	p.DryRun = true
	p.Mode = "native"
	p.Bans.Direction = "both"

	rep := &ImportReport{Policy: p}

	for _, rawLine := range strings.Split(cleanContent(raw), "\n") {
		line := stripInlineComment(rawLine)
		if line == "" {
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq < 0 {
			continue
		}
		key := strings.TrimSpace(line[:eq])
		val := strings.TrimSpace(line[eq+1:])
		val = strings.Trim(val, `"`)

		switch key {
		case "TCP_IN":
			ports, err := parsePortList(val)
			if err != nil {
				rep.Warnings = append(rep.Warnings, fmt.Sprintf("TCP_IN: %v", err))
				continue
			}
			rep.Policy.Ports.Inbound.TCP = ports
			rep.Mapped = append(rep.Mapped, "TCP_IN -> ports.inbound.tcp")
		case "TCP_OUT":
			ports, err := parsePortList(val)
			if err != nil {
				rep.Warnings = append(rep.Warnings, fmt.Sprintf("TCP_OUT: %v", err))
				continue
			}
			rep.Policy.Ports.Outbound.TCP = ports
			rep.Mapped = append(rep.Mapped, "TCP_OUT -> ports.outbound.tcp")
		case "UDP_IN":
			ports, err := parsePortList(val)
			if err != nil {
				rep.Warnings = append(rep.Warnings, fmt.Sprintf("UDP_IN: %v", err))
				continue
			}
			rep.Policy.Ports.Inbound.UDP = ports
			rep.Mapped = append(rep.Mapped, "UDP_IN -> ports.inbound.udp")
		case "UDP_OUT":
			ports, err := parsePortList(val)
			if err != nil {
				rep.Warnings = append(rep.Warnings, fmt.Sprintf("UDP_OUT: %v", err))
				continue
			}
			rep.Policy.Ports.Outbound.UDP = ports
			rep.Mapped = append(rep.Mapped, "UDP_OUT -> ports.outbound.udp")
		case "TCP6_IN":
			ports, err := parsePortList(val)
			if err != nil {
				rep.Warnings = append(rep.Warnings, fmt.Sprintf("TCP6_IN: %v", err))
				continue
			}
			for _, port := range ports {
				if !slices.Contains(rep.Policy.Ports.Inbound.TCP, port) {
					rep.Policy.Ports.Inbound.TCP = append(rep.Policy.Ports.Inbound.TCP, port)
				}
			}
			rep.Mapped = append(rep.Mapped, "TCP6_IN -> ports.inbound.tcp")
		case "TCP6_OUT":
			ports, err := parsePortList(val)
			if err != nil {
				rep.Warnings = append(rep.Warnings, fmt.Sprintf("TCP6_OUT: %v", err))
				continue
			}
			for _, port := range ports {
				if !slices.Contains(rep.Policy.Ports.Outbound.TCP, port) {
					rep.Policy.Ports.Outbound.TCP = append(rep.Policy.Ports.Outbound.TCP, port)
				}
			}
			rep.Mapped = append(rep.Mapped, "TCP6_OUT -> ports.outbound.tcp")
		case "UDP6_IN":
			ports, err := parsePortList(val)
			if err != nil {
				rep.Warnings = append(rep.Warnings, fmt.Sprintf("UDP6_IN: %v", err))
				continue
			}
			for _, port := range ports {
				if !slices.Contains(rep.Policy.Ports.Inbound.UDP, port) {
					rep.Policy.Ports.Inbound.UDP = append(rep.Policy.Ports.Inbound.UDP, port)
				}
			}
			rep.Mapped = append(rep.Mapped, "UDP6_IN -> ports.inbound.udp")
		case "UDP6_OUT":
			ports, err := parsePortList(val)
			if err != nil {
				rep.Warnings = append(rep.Warnings, fmt.Sprintf("UDP6_OUT: %v", err))
				continue
			}
			for _, port := range ports {
				if !slices.Contains(rep.Policy.Ports.Outbound.UDP, port) {
					rep.Policy.Ports.Outbound.UDP = append(rep.Policy.Ports.Outbound.UDP, port)
				}
			}
			rep.Mapped = append(rep.Mapped, "UDP6_OUT -> ports.outbound.udp")
		case "PORTFLOOD":
			for _, item := range strings.Split(val, ",") {
				item = strings.TrimSpace(item)
				if item == "" {
					continue
				}
				parts := strings.Split(item, ";")
				if len(parts) != 4 {
					rep.Warnings = append(rep.Warnings, fmt.Sprintf("PORTFLOOD malformed entry %q", item))
					continue
				}
				port, e1 := strconv.Atoi(parts[0])
				hit, e2 := strconv.Atoi(parts[2])
				win, e3 := strconv.Atoi(parts[3])
				if e1 != nil || e2 != nil || e3 != nil || port < 1 || port > 65535 || hit <= 0 || win <= 0 {
					rep.Warnings = append(rep.Warnings, fmt.Sprintf("PORTFLOOD invalid entry %q", item))
					continue
				}
				rep.Policy.Limits.PortFlood = append(rep.Policy.Limits.PortFlood, PortFloodRule{
					Port:   port,
					Proto:  strings.ToLower(parts[1]),
					Max:    hit,
					Window: fmt.Sprintf("%ds", win),
					Action: "temp_ban",
				})
			}
			rep.Mapped = append(rep.Mapped, "PORTFLOOD -> limits.portflood")
		case "CONNLIMIT":
			for _, item := range strings.Split(val, ",") {
				item = strings.TrimSpace(item)
				if item == "" {
					continue
				}
				parts := strings.Split(item, ";")
				if len(parts) != 2 {
					rep.Warnings = append(rep.Warnings, fmt.Sprintf("CONNLIMIT malformed entry %q", item))
					continue
				}
				port, e1 := strconv.Atoi(parts[0])
				maxC, e2 := strconv.Atoi(parts[1])
				if e1 != nil || e2 != nil || port < 1 || port > 65535 || maxC <= 0 {
					rep.Warnings = append(rep.Warnings, fmt.Sprintf("CONNLIMIT invalid entry %q", item))
					continue
				}
				rep.Policy.Limits.ConnLimit = append(rep.Policy.Limits.ConnLimit, ConnLimitRule{
					Port: port,
					Max:  maxC,
				})
			}
			rep.Mapped = append(rep.Mapped, "CONNLIMIT -> limits.connlimit")
		case "SYNFLOOD":
			switch val {
			case "1":
				rep.Policy.Limits.SynFlood.Enabled = true
				rep.Policy.Limits.SynFlood.Rate = 100
				rep.Policy.Limits.SynFlood.Burst = 30
				rep.Mapped = append(rep.Mapped, "SYNFLOOD -> limits.synflood")
			case "0", "":
				rep.Mapped = append(rep.Mapped, "SYNFLOOD -> limits.synflood (disabled)")
			default:
				rep.Warnings = append(rep.Warnings, fmt.Sprintf("SYNFLOOD unexpected value %q", val))
			}
		case "CC_DENY":
			if c := parseCountries(val); len(c) > 0 {
				rep.Policy.GeoIP.DenyCountries = c
				rep.Policy.GeoIP.Enabled = true
				rep.Mapped = append(rep.Mapped, "CC_DENY -> geoip.deny_countries (requires optional DB-IP Lite feed)")
			}
		case "CC_ALLOW":
			if c := parseCountries(val); len(c) > 0 {
				rep.Policy.GeoIP.AllowCountries = c
				rep.Policy.GeoIP.Enabled = true
				rep.Mapped = append(rep.Mapped, "CC_ALLOW -> geoip.allow_countries (requires optional DB-IP Lite feed)")
			}
		case "TESTING":
			rep.Mapped = append(rep.Mapped, "TESTING -> dry_run (always forced true after import)")
		default:
			rep.ManualReview = append(rep.ManualReview, fmt.Sprintf("%s=%s", key, val))
		}
	}

	// Import allow/ignore lists
	for _, fn := range []string{"csf.allow", "csf.ignore"} {
		fpath := filepath.Join(csfDir, fn)
		b, err := os.ReadFile(fpath)
		if err != nil {
			if !os.IsNotExist(err) {
				rep.Warnings = append(rep.Warnings, fmt.Sprintf("read %s: %v", fn, err))
			}
			continue
		}
		for _, ln := range strings.Split(cleanContent(b), "\n") {
			if stripInlineComment(ln) == "" {
				continue
			}
			target, ok := parseCSFTargetLine(ln)
			if !ok {
				rep.Warnings = append(rep.Warnings, fmt.Sprintf("%s unparseable line %q", fn, strings.TrimSpace(ln)))
				continue
			}
			if _, err := netip.ParseAddr(target); err == nil {
				if !slices.Contains(rep.Policy.Whitelist.StaticIPs, target) {
					rep.Policy.Whitelist.StaticIPs = append(rep.Policy.Whitelist.StaticIPs, target)
				}
			} else if _, err := netip.ParsePrefix(target); err == nil {
				if !slices.Contains(rep.Policy.Whitelist.StaticCIDRs, target) {
					rep.Policy.Whitelist.StaticCIDRs = append(rep.Policy.Whitelist.StaticCIDRs, target)
				}
			} else {
				rep.Warnings = append(rep.Warnings, fmt.Sprintf("%s skipped invalid target %q", fn, target))
			}
		}
		rep.Mapped = append(rep.Mapped, fn+" -> whitelist")
	}

	// Flag auxiliary CSF files requiring manual review
	for _, aux := range []string{"csf.redirect", "csf.pignore", "csfpre.sh", "csfpost.sh"} {
		if _, err := os.Stat(filepath.Join(csfDir, aux)); err == nil {
			rep.ManualReview = append(rep.ManualReview, "file:"+aux+" (manual review required)")
		}
	}

	if _, err := os.Stat(filepath.Join(csfDir, "csf.deny")); err == nil {
		rep.Mapped = append(rep.Mapped, "csf.deny (seed into dynamic bans on first live apply)")
	}

	if err := rep.Policy.Validate(); err != nil {
		return nil, fmt.Errorf("imported CSF policy failed validation: %w", err)
	}
	return rep, nil
}
