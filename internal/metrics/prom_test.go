package metrics

import (
	"strings"
	"testing"
)

func TestRenderPrometheus(t *testing.T) {
	out := RenderPrometheus(Snapshot{
		Mode:          "native",
		DryRun:        false,
		RingLen:       12,
		RingDropped:   3,
		TrackedIPs:    42,
		RejectedBans:  5,
		AdvisoryCount: 2,
		DockerBridges: 3,
	})
	for _, want := range []string{
		`nlkfw_dry_run{mode="native"} 0`,
		`nlkfw_ring_len 12`,
		`nlkfw_ring_dropped_total 3`,
		`nlkfw_tracked_ips 42`,
		`nlkfw_rejected_bans_total 5`,
		`nlkfw_advisory_findings 2`,
		`nlkfw_docker_bridges 3`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing metric line %q in:\n%s", want, out)
		}
	}
}
