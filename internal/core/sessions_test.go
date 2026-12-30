package core

import (
	"net/netip"
	"slices"
	"testing"
)

func TestParseProcNetEstablishedPeersIPv4AndIPv6(t *testing.T) {
	// 0100007F:0016 = 127.0.0.1:22, 057100CB:C350 = 203.0.113.5:50000 (little-endian), state 01 = ESTABLISHED
	// 00000000:0016 = 0.0.0.0:22 LISTEN (state 0A, must be ignored)
	// 057100CB:0050 = 203.0.113.5:80 (non-admin port, must be ignored)
	v4 := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1234
   1: 0A000001:0016 057100CB:C350 01 00000000:00000000 00:00000000 00000000     0        0 5678
   2: 0A000001:0016 0100007F:D000 01 00000000:00000000 00:00000000 00000000     0        0 5679
   3: 0A000001:0050 0A7100CB:C351 01 00000000:00000000 00:00000000 00000000     0        0 5680
`
	gotV4 := ParseProcNetEstablishedPeers(v4, false, []int{22})
	if len(gotV4) != 1 || gotV4[0] != netip.MustParseAddr("203.0.113.5") {
		t.Fatalf("expected [203.0.113.5], got %v", gotV4)
	}

	// IPv4-mapped IPv6 ::ffff:198.51.100.7 in /proc/net/tcp6 little-endian 32-bit words
	v6 := `  sl  local_address                         remote_address                        st
   0: 0000000000000000FFFF00000100000A:0016 0000000000000000FFFF0000076433C6:ABCD 01
`
	gotV6 := ParseProcNetEstablishedPeers(v6, true, []int{22})
	if !slices.Contains(gotV6, netip.MustParseAddr("198.51.100.7")) {
		t.Fatalf("expected unmapped 198.51.100.7, got %v", gotV6)
	}
}
