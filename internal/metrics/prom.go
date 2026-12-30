package metrics

import (
	"fmt"
	"strings"
)

// Snapshot holds operational counters exported in Prometheus text exposition format.
type Snapshot struct {
	Mode          string
	DryRun        bool
	RingLen       int
	RingDropped   uint64
	TrackedIPs    int
	RejectedBans  uint64
	AdvisoryCount int
	DockerBridges int
}

// RenderPrometheus formats s as valid Prometheus text exposition format (version 0.0.4).
func RenderPrometheus(s Snapshot) string {
	var b strings.Builder
	dry := 0
	if s.DryRun {
		dry = 1
	}
	b.WriteString("# HELP nlkfw_dry_run Whether the daemon is running in observe-only dry_run mode.\n")
	b.WriteString("# TYPE nlkfw_dry_run gauge\n")
	fmt.Fprintf(&b, "nlkfw_dry_run{mode=%q} %d\n", s.Mode, dry)

	b.WriteString("# HELP nlkfw_ring_len Current number of queued events in the ring buffer.\n")
	b.WriteString("# TYPE nlkfw_ring_len gauge\n")
	fmt.Fprintf(&b, "nlkfw_ring_len %d\n", s.RingLen)

	b.WriteString("# HELP nlkfw_ring_dropped_total Total events dropped due to ring buffer saturation.\n")
	b.WriteString("# TYPE nlkfw_ring_dropped_total counter\n")
	fmt.Fprintf(&b, "nlkfw_ring_dropped_total %d\n", s.RingDropped)

	b.WriteString("# HELP nlkfw_tracked_ips Number of IPs actively tracked by the correlator.\n")
	b.WriteString("# TYPE nlkfw_tracked_ips gauge\n")
	fmt.Fprintf(&b, "nlkfw_tracked_ips %d\n", s.TrackedIPs)

	b.WriteString("# HELP nlkfw_rejected_bans_total Ban requests refused by WhitelistGuard invariants.\n")
	b.WriteString("# TYPE nlkfw_rejected_bans_total counter\n")
	fmt.Fprintf(&b, "nlkfw_rejected_bans_total %d\n", s.RejectedBans)

	b.WriteString("# HELP nlkfw_advisory_findings Number of EoL/CVE inventory advisory findings.\n")
	b.WriteString("# TYPE nlkfw_advisory_findings gauge\n")
	fmt.Fprintf(&b, "nlkfw_advisory_findings %d\n", s.AdvisoryCount)

	b.WriteString("# HELP nlkfw_docker_bridges Number of auto-discovered Docker bridge interfaces.\n")
	b.WriteString("# TYPE nlkfw_docker_bridges gauge\n")
	fmt.Fprintf(&b, "nlkfw_docker_bridges %d\n", s.DockerBridges)
	return b.String()
}
