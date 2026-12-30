package core

import (
	"bufio"
	"fmt"
	"net/netip"
	"os"
	"sort"
	"time"

	"github.com/openserverfirewall/osfw/internal/advisory"
	"github.com/openserverfirewall/osfw/internal/correlate"
	"github.com/openserverfirewall/osfw/internal/detect"
	"github.com/openserverfirewall/osfw/internal/inventory"
	linuxlogs "github.com/openserverfirewall/osfw/internal/logs/linux"
	"github.com/openserverfirewall/osfw/internal/policy"
	"github.com/openserverfirewall/osfw/internal/whitelist"
	"github.com/openserverfirewall/osfw/pkg/protocol"
)

// ReplayFinding summarizes one IP that Shadow Mode would have banned.
type ReplayFinding struct {
	IP         netip.Addr `json:"ip"`
	Action     string     `json:"action"` // "temp_ban" | "perm_ban"
	Score      float64    `json:"score"`
	Layers     int        `json:"layers"`
	Reason     string     `json:"reason"`
	Advisories []string   `json:"advisories,omitempty"`
}

// ReplayReport is the zero-side-effect preview output of `nlkfw replay`.
type ReplayReport struct {
	LogPath    string          `json:"log_path"`
	Service    string          `json:"service"`
	LinesRead  int             `json:"lines_read"`
	EventsHit  int             `json:"events_hit"`
	WouldBan   []ReplayFinding `json:"would_ban"`
	Protected  int             `json:"protected_skipped"`
}

// ReplayLogFile evaluates a historical log file against policy, leaky buckets, advisory virtual patches,
// and correlation scoring completely in-memory with ZERO firewall modifications.
func ReplayLogFile(logPath, service string, p policy.Policy, items []inventory.Component, now time.Time) (*ReplayReport, error) {
	f, err := os.Open(logPath)
	if err != nil {
		return nil, fmt.Errorf("open replay log %q: %w", logPath, err)
	}
	defer f.Close()

	trusted, err := p.ParsedTrustedProxies()
	if err != nil {
		return nil, err
	}
	guard, err := whitelist.New(whitelist.Config{
		StaticIPs:         p.Whitelist.StaticIPs,
		StaticCIDRs:       p.Whitelist.StaticCIDRs,
		IncludeLoopback:   p.Whitelist.IncludeLoopback,
		IncludePrivate:    p.Whitelist.IncludePrivate,
		K8sProtectedCIDRs: p.Whitelist.K8sProtectedCIDRs,
	})
	if err != nil {
		return nil, err
	}
	parser := linuxlogs.NewParser(trusted)
	buckets, _ := detect.NewLeakyBucketEngine(DefaultScenarios(), 50000)
	adv := advisory.NewEngine()
	invFind := adv.EvaluateInventory(items)
	dir := protocol.Direction(p.Bans.Direction)
	if !dir.Valid() {
		dir = protocol.DirectionBoth
	}
	corr := correlate.New(correlate.Config{
		HalfLife:         30 * time.Minute,
		TempBanThreshold: 70,
		PermBanThreshold: 95,
		TempBanTTL:       time.Hour,
		SubnetAutoBan:    p.Bans.SubnetAutoBan,
		Direction:        dir,
		MaxTrackedIPs:    50000,
	}, guard)

	rep := &ReplayReport{LogPath: logPath, Service: service}
	hits := make(map[netip.Addr]*ReplayFinding)
	seenAdv := make(map[netip.Addr]map[string]bool)

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		ln := sc.Text()
		rep.LinesRead++
		ev, advID, ok := parseEventWithAdvisory(parser, adv, buckets, service, ln, trusted, invFind, now)
		if !ok {
			continue
		}
		rep.EventsHit++
		if prot, _ := guard.IsProtectedAddr(ev.SourceIP); prot {
			rep.Protected++
			continue
		}
		if advID != "" {
			if seenAdv[ev.SourceIP] == nil {
				seenAdv[ev.SourceIP] = make(map[string]bool)
			}
			seenAdv[ev.SourceIP][advID] = true
		}
		dec := corr.Process(ev, now)
		if dec.Action != "none" && dec.Request != nil {
			var advList []string
			for k := range seenAdv[ev.SourceIP] {
				advList = append(advList, k)
			}
			sort.Strings(advList)
			hits[ev.SourceIP] = &ReplayFinding{
				IP:         ev.SourceIP,
				Action:     dec.Action,
				Score:      dec.Score,
				Layers:     dec.Layers,
				Reason:     dec.Request.Reason,
				Advisories: advList,
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read replay log %q: %w", logPath, err)
	}
	for _, rf := range hits {
		rep.WouldBan = append(rep.WouldBan, *rf)
	}
	sort.Slice(rep.WouldBan, func(i, j int) bool {
		if rep.WouldBan[i].Score != rep.WouldBan[j].Score {
			return rep.WouldBan[i].Score > rep.WouldBan[j].Score
		}
		return rep.WouldBan[i].IP.Compare(rep.WouldBan[j].IP) < 0
	})
	return rep, nil
}
