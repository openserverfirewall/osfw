package core

import (
	"net/netip"
	"time"

	"github.com/snowsoft/trustwall/internal/detect"
	"github.com/snowsoft/trustwall/internal/logs"
	linuxlogs "github.com/snowsoft/trustwall/internal/logs/linux"
)

// LogSourceSpec describes a file-backed security log source tailed by the daemon.
type LogSourceSpec struct {
	Service string
	Path    string
}

type attachedSource struct {
	service string
	tailer  *logs.Tailer
}

// DefaultScenarios returns balanced baseline CrowdSec-style leaky-bucket rules.
// Overflow severities are tuned to trigger temp_ban cleanly (NOT instant perm_ban on first burst).
func DefaultScenarios() []detect.Scenario {
	return []detect.Scenario{
		{ID: "ssh-brute", Service: "sshd", Filter: "login_failure", GroupBy: "ip", Capacity: 4, LeakRate: 2 * time.Minute, Severity: 30},
		{ID: "panel-brute", Service: "directadmin", Filter: "login_failure", GroupBy: "ip", Capacity: 4, LeakRate: 2 * time.Minute, Severity: 30},
		{ID: "mail-brute", Service: "mail", Filter: "auth_failure", GroupBy: "ip", Capacity: 6, LeakRate: 2 * time.Minute, Severity: 25},
		{ID: "waf-repeat", Service: "modsecurity", Filter: "waf_block", GroupBy: "ip", Capacity: 3, LeakRate: 5 * time.Minute, Severity: 30},
		{ID: "coraza-repeat", Service: "coraza", Filter: "waf_block", GroupBy: "ip", Capacity: 3, LeakRate: 5 * time.Minute, Severity: 30},
		{ID: "ja4-scrape", Service: "httpd", Filter: "http_probe", GroupBy: "ip+ja4", Capacity: 10, LeakRate: 30 * time.Second, Severity: 35},
	}
}

// AttachSources registers log tailers and trusted proxy CIDRs for live parsing.
func (d *Daemon) AttachSources(specs []LogSourceSpec, trustedProxies []netip.Prefix) {
	d.attachSources(specs, trustedProxies, false)
}

// AttachSourcesAtEnd registers live log tailers positioned at EOF so startup never replays old logs.
func (d *Daemon) AttachSourcesAtEnd(specs []LogSourceSpec, trustedProxies []netip.Prefix) {
	d.attachSources(specs, trustedProxies, true)
}

func (d *Daemon) attachSources(specs []LogSourceSpec, trustedProxies []netip.Prefix, seekEnd bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.parser = linuxlogs.NewParser(trustedProxies)
	if d.buckets == nil {
		d.buckets, _ = detect.NewLeakyBucketEngine(DefaultScenarios(), 50000)
	}
	d.sources = make([]attachedSource, 0, len(specs))
	for _, s := range specs {
		tl := logs.NewTailer(s.Path, 65536)
		if seekEnd {
			tl.SeekToEnd()
		}
		d.sources = append(d.sources, attachedSource{
			service: s.Service,
			tailer:  tl,
		})
	}
}

// PollSourcesOnce reads newly appended lines from all attached sources and pushes parsed events into the ring buffer.
func (d *Daemon) PollSourcesOnce(now time.Time) error {
	d.mu.Lock()
	sources := d.sources
	parser := d.parser
	buckets := d.buckets
	d.mu.Unlock()

	if parser == nil || len(sources) == 0 {
		return nil
	}
	for _, src := range sources {
		lines, err := src.tailer.Poll()
		if err != nil {
			continue
		}
		for _, ln := range lines {
			ev, ok := parser.ParseLine(src.service, ln, now)
			if !ok {
				continue
			}
			if ja4 := logs.ExtractJA4FromJSON([]byte(ln)); ja4 != "" {
				if ev.Fields == nil {
					ev.Fields = make(map[string]string)
				}
				ev.Fields["ja4"] = ja4
			}
			if buckets != nil {
				if over, _, sev := buckets.Eval(ev, now); over && sev > ev.Severity {
					// Add a bounded overflow boost (cap at 30) rather than stacking to instant perm_ban.
					ev.Severity = sev
				}
			}
			// Keep single-hit base contribution modest so first burst hits TempBanThreshold, not PermBanThreshold.
			if ev.Severity > 25 {
				ev.Severity = 25
			}
			d.ring.Push(ev)
		}
	}
	return nil
}
