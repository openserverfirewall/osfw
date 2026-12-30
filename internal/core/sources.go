package core

import (
	"net/netip"
	"strings"
	"time"

	"github.com/snowsoft/trustwall/internal/advisory"
	"github.com/snowsoft/trustwall/internal/detect"
	"github.com/snowsoft/trustwall/internal/docker"
	"github.com/snowsoft/trustwall/internal/inventory"
	"github.com/snowsoft/trustwall/internal/logs"
	linuxlogs "github.com/snowsoft/trustwall/internal/logs/linux"
	"github.com/snowsoft/trustwall/pkg/protocol"
)

// ProtectDocker registers discovered Docker subnets into WhitelistGuard so container
// outbound, DNS, and inter-container traffic are NEVER blocked by TrustWall.
func (d *Daemon) ProtectDocker(info docker.Info) {
	d.mu.Lock()
	d.dockerInfo = info
	d.mu.Unlock()
	if info.Detected && len(info.Subnets) > 0 {
		_ = d.guard.SetDynamic("docker", info.Subnets)
	}
}

// SetInventory stores discovered PHP/service versions and evaluates EoL/CVE advisories.
func (d *Daemon) SetInventory(items []inventory.Component) {
	var findings []advisory.Finding
	if d.advisories != nil {
		findings = d.advisories.EvaluateInventory(items)
	}
	d.mu.Lock()
	d.invItems = items
	d.invFind = findings
	d.mu.Unlock()
}

func extractLeadingIP(line string) (netip.Addr, bool) {
	sp := strings.IndexByte(line, ' ')
	if sp <= 0 {
		return netip.Addr{}, false
	}
	a, err := netip.ParseAddr(line[:sp])
	if err != nil {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}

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
	adv := d.advisories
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
			// Also catch modern CVE/.env/SSRF/PHP-CGI exploit attempts even on HTTP 404/200 lines.
			if adv != nil {
				if hit, matched := adv.MatchLine(ln); matched {
					if !ok {
						if ip, iok := extractLeadingIP(ln); iok {
							ev = protocol.SecurityEvent{
								SourceIP:  ip,
								Service:   src.service,
								EventType: "exploit_probe",
								Severity:  hit.Severity,
								RawLine:   ln,
								Timestamp: now,
								Fields:    map[string]string{"advisory_id": hit.ID},
							}
							ok = true
						}
					} else {
						if hit.Severity > ev.Severity {
							ev.Severity = hit.Severity
						}
						if ev.Fields == nil {
							ev.Fields = make(map[string]string)
						}
						ev.Fields["advisory_id"] = hit.ID
					}
				}
			}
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
					ev.Severity = sev
				}
			}
			// Keep regular single-hit severity capped, but allow high-confidence exploit probes up to 35
			// so 3 distinct exploit probes (3*25 = 75 >= 70) trigger temp_ban quickly.
			maxSev := 25
			if ev.EventType == "exploit_probe" && maxSev < 30 {
				maxSev = 30
			}
			if ev.Severity > maxSev {
				ev.Severity = maxSev
			}
			d.ring.Push(ev)
		}
	}
	return nil
}
