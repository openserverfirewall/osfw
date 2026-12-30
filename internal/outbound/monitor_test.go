package outbound

import (
	"net/netip"
	"testing"
)

func TestInspectProcNetTCPDetectsMinerAndReverseShell(t *testing.T) {
	// 057100CB = 203.0.113.5, 0D05 = 3333 (Stratum), 115C = 4444 (C2/shell), 01BB = 443 (benign)
	// Local ports: 9000 -> 36864 (ephemeral >= 32768)
	sample := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0A000001:9000 057100CB:0D05 01 00000000:00000000 00:00000000 00000000   1001 0 100
   1: 0A000001:9001 057100CB:115C 01 00000000:00000000 00:00000000 00000000      0 0 101
   2: 0A000001:9002 057100CB:01BB 01 00000000:00000000 00:00000000 00000000   1001 0 102
   3: 0A000001:9003 0100007F:115C 01 00000000:00000000 00:00000000 00000000      0 0 103
`
	found := InspectProcNetTCP(sample, false)
	if len(found) != 2 {
		t.Fatalf("expected 2 suspicious outbound connections (3333 + 4444), got %+v", found)
	}
	if found[0].Category != "miner" || found[0].RemoteIP != netip.MustParseAddr("203.0.113.5") || found[0].UID != "1001" {
		t.Fatalf("unexpected miner finding: %+v", found[0])
	}
	if found[1].Category != "c2_shell" || found[1].Severity != "critical" {
		t.Fatalf("unexpected C2 finding: %+v", found[1])
	}
}
