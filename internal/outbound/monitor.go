package outbound

import (
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

// SuspiciousPorts maps classic outbound crypto-miner Stratum & C2/reverse-shell ports to reasons.
var SuspiciousPorts = map[int]struct {
	Category string
	Severity string
	Reason   string
}{
	3333:  {Category: "miner", Severity: "high", Reason: "Stratum crypto-mining pool port"},
	4444:  {Category: "c2_shell", Severity: "critical", Reason: "Common reverse shell / Metasploit / miner port"},
	5555:  {Category: "miner", Severity: "high", Reason: "Common mining pool / ADB exploit port"},
	6667:  {Category: "c2_irc", Severity: "high", Reason: "IRC botnet C2 port"},
	6697:  {Category: "c2_irc", Severity: "medium", Reason: "IRC-TLS botnet C2 port"},
	7777:  {Category: "miner", Severity: "high", Reason: "Common Stratum mining port"},
	1337:  {Category: "c2_shell", Severity: "high", Reason: "Common reverse shell / C2 port"},
	14433: {Category: "miner", Severity: "high", Reason: "Monero/Stratum TLS mining port"},
	14444: {Category: "miner", Severity: "high", Reason: "Monero/Stratum mining port"},
	31337: {Category: "c2_shell", Severity: "critical", Reason: "Classic backdoor / reverse shell port"},
	45700: {Category: "miner", Severity: "high", Reason: "MinerGate / mining pool port"},
}

// Finding reports one suspicious outbound ESTABLISHED connection.
type Finding struct {
	LocalPort  int        `json:"local_port"`
	RemoteIP   netip.Addr `json:"remote_ip"`
	RemotePort int        `json:"remote_port"`
	Category   string     `json:"category"`
	Severity   string     `json:"severity"`
	Reason     string     `json:"reason"`
	UID        string     `json:"uid,omitempty"`
}

func parseEndpoint(ep string, isIPv6 bool) (netip.Addr, int, bool) {
	colon := strings.IndexByte(ep, ':')
	if colon <= 0 || colon >= len(ep)-1 {
		return netip.Addr{}, 0, false
	}
	raw, err := hex.DecodeString(ep[:colon])
	if err != nil {
		return netip.Addr{}, 0, false
	}
	port, err := strconv.ParseUint(ep[colon+1:], 16, 16)
	if err != nil {
		return netip.Addr{}, 0, false
	}
	if !isIPv6 {
		if len(raw) != 4 {
			return netip.Addr{}, 0, false
		}
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], binary.BigEndian.Uint32(raw))
		return netip.AddrFrom4(b), int(port), true
	}
	if len(raw) != 16 {
		return netip.Addr{}, 0, false
	}
	var b [16]byte
	for i := 0; i < 16; i += 4 {
		binary.LittleEndian.PutUint32(b[i:i+4], binary.BigEndian.Uint32(raw[i:i+4]))
	}
	return netip.AddrFrom16(b).Unmap(), int(port), true
}

// InspectProcNetTCP scans `/proc/net/tcp` or `/proc/net/tcp6` text for suspicious outbound
// ESTABLISHED connections (ignoring ephemeral local listener replies where localPort is privileged/service).
func InspectProcNetTCP(content string, isIPv6 bool) []Finding {
	var out []Finding
	for _, line := range strings.Split(content, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 8 || fields[0] == "sl" {
			continue
		}
		if fields[3] != "01" { // TCP_ESTABLISHED
			continue
		}
		_, localPort, ok1 := parseEndpoint(fields[1], isIPv6)
		remIP, remPort, ok2 := parseEndpoint(fields[2], isIPv6)
		if !ok1 || !ok2 || !remIP.IsValid() || remIP.IsLoopback() || remIP.IsPrivate() || remIP.IsUnspecified() {
			continue
		}
		// Only inspect outbound-initiated connections (client ephemeral local port >= 32768).
		if localPort < 32768 {
			continue
		}
		if meta, bad := SuspiciousPorts[remPort]; bad {
			out = append(out, Finding{
				LocalPort:  localPort,
				RemoteIP:   remIP,
				RemotePort: remPort,
				Category:   meta.Category,
				Severity:   meta.Severity,
				Reason:     meta.Reason,
				UID:        fields[7],
			})
		}
	}
	return out
}

// ScanLive reads `/proc/net/tcp` and `/proc/net/tcp6` on Linux (returns nil on unsupported OS).
func ScanLive() []Finding {
	var out []Finding
	if b, err := os.ReadFile("/proc/net/tcp"); err == nil {
		out = append(out, InspectProcNetTCP(string(b), false)...)
	}
	if b, err := os.ReadFile("/proc/net/tcp6"); err == nil {
		out = append(out, InspectProcNetTCP(string(b), true)...)
	}
	return out
}
