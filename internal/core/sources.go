package core

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/openserverfirewall/osfw/internal/advisory"
	"github.com/openserverfirewall/osfw/internal/alert"
	"github.com/openserverfirewall/osfw/internal/detect"
	"github.com/openserverfirewall/osfw/internal/docker"
	"github.com/openserverfirewall/osfw/internal/inventory"
	"github.com/openserverfirewall/osfw/internal/logs"
	linuxlogs "github.com/openserverfirewall/osfw/internal/logs/linux"
	"github.com/openserverfirewall/osfw/pkg/protocol"
)

var reAccessLogStatus = regexp.MustCompile(`"[^"]*"\s+(\d{3})\b`)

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

// SetInventory stores discovered PHP/service versions, evaluates EoL/CVE advisories with
// OS-specific upgrade hints, and dispatches rate-limited webhook alerts for critical/high findings.
func (d *Daemon) SetInventory(items []inventory.Component) {
	d.mu.Lock()
	osFam := d.osFamily
	notifier := d.notifier
	adv := d.advisories
	d.mu.Unlock()

	var findings []advisory.Finding
	if adv != nil {
		findings = adv.EvaluateInventoryForOS(items, osFam)
	}
	d.mu.Lock()
	d.invItems = items
	d.invFind = findings
	d.mu.Unlock()

	if notifier != nil {
		now := time.Now().UTC()
		for _, f := range findings {
			if f.Severity != "critical" && f.Severity != "high" {
				continue
			}
			msg := fmt.Sprintf("%s %s affected by %s", f.Component, f.Version, f.ID)
			if f.FixedVersion != "" {
				msg += fmt.Sprintf(" (fixed in %s)", f.FixedVersion)
			}
			if f.UpgradeHint != "" {
				msg += fmt.Sprintf(" — upgrade: %s", f.UpgradeHint)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_, _ = notifier.Send(ctx, alert.Event{
				Kind:      "advisory",
				Target:    f.Component + ":" + f.ID,
				Severity:  f.Severity,
				Message:   msg,
				Timestamp: now,
				Meta: map[string]any{
					"version":       f.Version,
					"fixed_version": f.FixedVersion,
					"confidence":    f.Confidence,
					"cvss":          f.CVSS,
				},
			}, now)
			cancel()
		}
	}
}

func isWebService(svc string) bool {
	switch strings.ToLower(strings.TrimSpace(svc)) {
	case "httpd", "nginx", "apache", "apache2", "caddy", "json_ja4", "k8s_json", "k8s", "modsecurity", "coraza", "waf":
		return true
	default:
		return false
	}
}

func extractClientIPAndStatus(line string, trusted []netip.Prefix) (netip.Addr, int, bool) {
	trim := strings.TrimSpace(line)
	if strings.HasPrefix(trim, "{") {
		var rec struct {
			RemoteAddr string `json:"remote_addr"`
			ClientIP   string `json:"client_ip"`
			XFF        string `json:"x_forwarded_for"`
			Status     int    `json:"status"`
		}
		if err := json.Unmarshal([]byte(trim), &rec); err == nil {
			raw := rec.RemoteAddr
			if raw == "" {
				raw = rec.ClientIP
			}
			if a, err := netip.ParseAddr(strings.TrimSpace(raw)); err == nil {
				real := linuxlogs.ExtractClientIP(a, rec.XFF, trusted)
				return real, rec.Status, real.IsValid()
			}
		}
		return netip.Addr{}, 0, false
	}
	sp := strings.IndexByte(trim, ' ')
	if sp <= 0 {
		return netip.Addr{}, 0, false
	}
	a, err := netip.ParseAddr(trim[:sp])
	if err != nil {
		return netip.Addr{}, 0, false
	}
	status := 0
	if m := reAccessLogStatus.FindStringSubmatch(trim); len(m) == 2 {
		if n, serr := strconv.Atoi(m[1]); serr == nil {
			status = n
		}
	}
	return a.Unmap(), status, true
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
	d.trustedProxies = append([]netip.Prefix(nil), trustedProxies...)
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

// parseEventWithAdvisory parses a single log line using parser, advisory virtual patches,
// leaky buckets, and EoL/CVE severity tightening. Shared cleanly between live polling and Shadow Mode replay.
func parseEventWithAdvisory(
	parser *linuxlogs.Parser,
	adv *advisory.Engine,
	buckets *detect.LeakyBucketEngine,
	service, ln string,
	trusted []netip.Prefix,
	invFind []advisory.Finding,
	now time.Time,
) (protocol.SecurityEvent, string, bool) {
	ev, ok := parser.ParseLine(service, ln, now)
	advMatched := false
	advID := ""
	// Also catch modern CVE/.env/SSRF/PHP-CGI exploit attempts even on HTTP 404/non-200 lines.
	if adv != nil {
		if hit, matched := adv.MatchLineForService(service, ln); matched {
			ip, status, iok := extractClientIPAndStatus(ln, trusted)
			// Skip noisy synthetic bans on HTTP 200 for dual-use endpoints/query mentions.
			if !ok && status == 200 && (hit.ID == "WP-XMLRPC" || hit.ID == "CLOUD-SSRF") {
				matched = false
			}
			if matched {
				if !ok && iok {
					ev = protocol.SecurityEvent{
						SourceIP:  ip,
						Service:   service,
						EventType: "exploit_probe",
						Severity:  hit.Severity,
						RawLine:   ln,
						Timestamp: now,
						Fields:    map[string]string{"advisory_id": hit.ID},
					}
					ok = true
					advMatched = true
					advID = hit.ID
				} else if ok {
					if hit.Severity > ev.Severity {
						ev.Severity = hit.Severity
					}
					if ev.Fields == nil {
						ev.Fields = make(map[string]string)
					}
					ev.Fields["advisory_id"] = hit.ID
					advMatched = true
					advID = hit.ID
				}
			}
		}
	}
	if !ok {
		return protocol.SecurityEvent{}, "", false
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
	// Keep regular single-hit severity capped at 25; advisory exploit probes cap at 35
	// before applying any EoL/CVE virtual-patch multiplier (capped at 55 after multiplier).
	maxSev := 25
	if advMatched || ev.EventType == "exploit_probe" {
		maxSev = 35
	}
	if ev.Severity > maxSev {
		ev.Severity = maxSev
	}
	if advMatched && adv != nil && len(invFind) > 0 {
		mult := adv.RecommendedMultiplier(service, invFind)
		if isWebService(service) {
			for _, comp := range []string{"php", "apache", "nginx"} {
				if cm := adv.RecommendedMultiplier(comp, invFind); cm > mult {
					mult = cm
				}
			}
		}
		if mult > 1.0 {
			ev.Severity = int(math.Round(float64(ev.Severity) * mult))
			if ev.Severity > 55 {
				ev.Severity = 55
			}
		}
	}
	return ev, advID, true
}

// PollSourcesOnce reads newly appended lines from all attached sources and pushes parsed events into the ring buffer.
func (d *Daemon) PollSourcesOnce(now time.Time) error {
	d.mu.Lock()
	sources := d.sources
	parser := d.parser
	buckets := d.buckets
	adv := d.advisories
	invFind := append([]advisory.Finding(nil), d.invFind...)
	trusted := append([]netip.Prefix(nil), d.trustedProxies...)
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
			ev, _, ok := parseEventWithAdvisory(parser, adv, buckets, src.service, ln, trusted, invFind, now)
			if !ok {
				continue
			}
			d.ring.Push(ev)
		}
	}
	return nil
}
