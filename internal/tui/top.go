package tui

import (
	"fmt"
	"strings"
	"time"

	"github.com/openserverfirewall/osfw/internal/advisory"
	"github.com/openserverfirewall/osfw/internal/auditcheck"
	"github.com/openserverfirewall/osfw/internal/correlate"
	"github.com/openserverfirewall/osfw/internal/docker"
)

const (
	ansiReset   = "\033[0m"
	ansiBold    = "\033[1m"
	ansiEmerald = "\033[32m"
	ansiAmber   = "\033[33m"
	ansiRed     = "\033[31m"
	ansiDim     = "\033[2m"
	ansiClear   = "\033[2J\033[H"
)

// Snapshot is the state rendered on each frame of `nlkfw top`.
type Snapshot struct {
	Version     string
	Mode        string
	DryRun      bool
	RingLen     int
	RingDropped uint64
	TrackedIPs  int
	Rejected    uint64
	TopThreats  []correlate.IPSummary
	Docker      docker.Info
	Advisories  []advisory.Finding
	Score       *auditcheck.Report
	PendingID   string
	UpdatedAt   time.Time
}

func scoreColor(pct int) string {
	switch {
	case pct >= 80:
		return ansiEmerald
	case pct >= 60:
		return ansiAmber
	default:
		return ansiRed
	}
}

func sevColor(sev string) string {
	switch strings.ToLower(sev) {
	case "critical", "high":
		return ansiRed
	case "medium":
		return ansiAmber
	default:
		return ansiEmerald
	}
}

// RenderFrame produces a clean, zero-dependency ANSI terminal dashboard frame.
func RenderFrame(s Snapshot, clear bool, useColor bool) string {
	c := func(code, text string) string {
		if !useColor {
			return text
		}
		return code + text + ansiReset
	}
	var b strings.Builder
	if clear {
		b.WriteString(ansiClear)
	}
	ts := s.UpdatedAt
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	modeTag := c(ansiEmerald, "ENFORCING")
	if s.DryRun {
		modeTag = c(ansiAmber, "DRY-RUN")
	}
	scoreStr := ""
	if s.Score != nil {
		scoreStr = "  |  Score: " + c(scoreColor(s.Score.Percent), fmt.Sprintf("%s (%d/100)", s.Score.Grade, s.Score.Percent))
	}
	fmt.Fprintf(&b, "%s  mode=%s  %s%s  %s\n",
		c(ansiBold, "OSFW ("+s.Version+")"),
		s.Mode, modeTag, scoreStr,
		c(ansiDim, ts.Format("15:04:05 UTC")),
	)
	if s.PendingID != "" {
		fmt.Fprintf(&b, "%s\n", c(ansiAmber, "[!] Dead-man's switch active (id="+s.PendingID+") — run: nlkfw confirm --id "+s.PendingID))
	}
	b.WriteString(strings.Repeat("─", 78) + "\n")
	fmt.Fprintf(&b, "Ring: %-6d  Dropped: %-6d  Tracked IPs: %-6d  Rejected: %-5d  Docker: %d bridges\n",
		s.RingLen, s.RingDropped, s.TrackedIPs, s.Rejected, len(s.Docker.Bridges))
	if len(s.Docker.Bridges) > 0 {
		fmt.Fprintf(&b, "  Bridges: %s  |  Subnets: %v\n", strings.Join(s.Docker.Bridges, ", "), s.Docker.Subnets)
	}

	b.WriteString("\n" + c(ansiBold, "Top Threats") + "\n")
	if len(s.TopThreats) == 0 {
		b.WriteString("  " + c(ansiDim, "No active threats tracked.") + "\n")
	} else {
		fmt.Fprintf(&b, "  %-20s %7s %7s %6s  %-10s %s\n", "IP", "SCORE", "LAYERS", "RECID", "ACTION", "SERVICES")
		for _, t := range s.TopThreats {
			act := t.LastAction
			if act == "perm_ban" {
				act = c(ansiRed, act)
			} else if act == "temp_ban" {
				act = c(ansiAmber, act)
			}
			fmt.Fprintf(&b, "  %-20s %7.1f %7d %6d  %-10s %s\n",
				t.IP.String(), t.Score, len(t.Layers), t.Recidivism, act, strings.Join(t.Layers, ","))
		}
	}

	b.WriteString("\n" + c(ansiBold, "CVE & EoL Advisories") + "\n")
	if len(s.Advisories) == 0 {
		b.WriteString("  " + c(ansiEmerald, "OK: no vulnerable versions matched.") + "\n")
	} else {
		limit := len(s.Advisories)
		if limit > 8 {
			limit = 8
		}
		for _, f := range s.Advisories[:limit] {
			fix := ""
			if f.FixedVersion != "" {
				fix = " -> " + f.FixedVersion
			}
			fmt.Fprintf(&b, "  [%s] %-10s %-8s%s (%s)\n",
				c(sevColor(f.Severity), strings.ToUpper(f.Severity)),
				f.Component, f.Version, fix, f.ID)
		}
	}

	b.WriteString("\n" + c(ansiDim, "Keys: [r] refresh  [q] quit") + "\n")
	return b.String()
}
