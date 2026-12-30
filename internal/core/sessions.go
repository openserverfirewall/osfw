package core

import (
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
)

// ParseProcNetEstablishedPeers extracts unique remote peer IPs from `/proc/net/tcp` or `/proc/net/tcp6`
// lines for ESTABLISHED (state 01) connections targeting any port in adminPorts (e.g. 22).
// Pure function so it is deterministically testable on Linux and Windows.
func ParseProcNetEstablishedPeers(content string, isIPv6 bool, adminPorts []int) []netip.Addr {
	if len(adminPorts) == 0 {
		return nil
	}
	var out []netip.Addr
	for _, line := range strings.Split(content, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 || fields[0] == "sl" {
			continue
		}
		// TCP_ESTABLISHED == "01"
		if fields[3] != "01" {
			continue
		}
		_, localPort, ok := parseProcEndpoint(fields[1], isIPv6)
		if !ok || !slices.Contains(adminPorts, localPort) {
			continue
		}
		remAddr, _, ok := parseProcEndpoint(fields[2], isIPv6)
		if !ok || !remAddr.IsValid() || remAddr.IsUnspecified() || remAddr.IsLoopback() {
			continue
		}
		u := remAddr.Unmap()
		if !slices.Contains(out, u) {
			out = append(out, u)
		}
	}
	return out
}

func parseProcEndpoint(ep string, isIPv6 bool) (netip.Addr, int, bool) {
	colon := strings.IndexByte(ep, ':')
	if colon <= 0 || colon >= len(ep)-1 {
		return netip.Addr{}, 0, false
	}
	ipHex := ep[:colon]
	portVal, err := strconv.ParseUint(ep[colon+1:], 16, 16)
	if err != nil {
		return netip.Addr{}, 0, false
	}
	raw, err := hex.DecodeString(ipHex)
	if err != nil {
		return netip.Addr{}, 0, false
	}
	if !isIPv6 {
		if len(raw) != 4 {
			return netip.Addr{}, 0, false
		}
		// /proc/net/tcp stores IPv4 addresses in host (little-endian on x86/arm64) byte order.
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], binary.BigEndian.Uint32(raw))
		return netip.AddrFrom4(b), int(portVal), true
	}
	if len(raw) != 16 {
		return netip.Addr{}, 0, false
	}
	// /proc/net/tcp6 stores four 32-bit little-endian words.
	var b [16]byte
	for i := 0; i < 16; i += 4 {
		binary.LittleEndian.PutUint32(b[i:i+4], binary.BigEndian.Uint32(raw[i:i+4]))
	}
	return netip.AddrFrom16(b).Unmap(), int(portVal), true
}

// DiscoverActiveAdminSessions reads `/proc/net/tcp` and `/proc/net/tcp6` on Linux to protect
// currently authenticated SSH/RDP admin sessions from policy-change lockouts.
func DiscoverActiveAdminSessions(adminPorts []int) []netip.Addr {
	if len(adminPorts) == 0 {
		adminPorts = []int{22}
	}
	var out []netip.Addr
	if b, err := os.ReadFile("/proc/net/tcp"); err == nil {
		for _, a := range ParseProcNetEstablishedPeers(string(b), false, adminPorts) {
			if !slices.Contains(out, a) {
				out = append(out, a)
			}
		}
	}
	if b, err := os.ReadFile("/proc/net/tcp6"); err == nil {
		for _, a := range ParseProcNetEstablishedPeers(string(b), true, adminPorts) {
			if !slices.Contains(out, a) {
				out = append(out, a)
			}
		}
	}
	return out
}
