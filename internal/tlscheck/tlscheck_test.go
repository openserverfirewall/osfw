package tlscheck

import "testing"

func TestInspectProcNetListenersFlagsWildcardDB(t *testing.T) {
	sample := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:18EB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1
   1: 0100007F:0CEA 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12346 1
`
	// 0x18EB = 6379 (Redis on 0.0.0.0), 0x0CEA = 3306 (MySQL on 127.0.0.1 - safe)
	finds := InspectProcNetListeners(sample, false)
	if len(finds) != 1 || finds[0].Port != 6379 || finds[0].Severity != "critical" {
		t.Fatalf("expected only wildcard Redis 6379, got %+v", finds)
	}
}
