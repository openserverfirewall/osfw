package auditcheck

import (
	"os"
	"strings"
	"time"

	"github.com/openserverfirewall/osfw/internal/advisory"
	"github.com/openserverfirewall/osfw/internal/docker"
	"github.com/openserverfirewall/osfw/internal/hardening"
	"github.com/openserverfirewall/osfw/internal/persist"
	"github.com/openserverfirewall/osfw/internal/policy"
	"github.com/openserverfirewall/osfw/internal/tlscheck"
)

// CheckResult captures one scored security control check and actionable remediation guidance.
type CheckResult struct {
	ID             string `json:"id"`
	Category       string `json:"category"` // "firewall" | "supply_chain" | "cve_runtime" | "os_hardening"
	Title          string `json:"title"`
	Status         string `json:"status"` // "pass" | "warn" | "fail"
	Points         int    `json:"points"`
	MaxPoints      int    `json:"max_points"`
	Recommendation string `json:"recommendation,omitempty"`
	FixHint        string `json:"fix_hint,omitempty"`
}

// Report aggregates all weighted checks into a 0-100 posture score and letter grade.
type Report struct {
	Score           int           `json:"score"`
	MaxScore        int           `json:"max_score"`
	Percent         int           `json:"percent"`
	Grade           string        `json:"grade"` // A+, A, B, C, D, F
	Passed          int           `json:"passed"`
	Warnings        int           `json:"warnings"`
	Failed          int           `json:"failed"`
	Checks          []CheckResult `json:"checks"`
	Recommendations []string      `json:"recommendations"`
}

// Probe abstracts host config reads for deterministic cross-platform testing.
type Probe interface {
	ReadFile(path string) (string, bool)
}

// LiveProbe reads real OS configuration files when permitted.
type LiveProbe struct{}

func (LiveProbe) ReadFile(p string) (string, bool) {
	b, err := os.ReadFile(p)
	if err != nil {
		return "", false
	}
	return string(b), true
}

// Input bundles the host state evaluated by Evaluate.
type Input struct {
	Policy       policy.Policy
	Docker       docker.Info
	Findings     []advisory.Finding
	CsgetActive  bool
	OSFamily     string
	Probe        Probe
}

func gradeFor(pct int) string {
	switch {
	case pct >= 95:
		return "A+"
	case pct >= 85:
		return "A"
	case pct >= 75:
		return "B"
	case pct >= 60:
		return "C"
	case pct >= 40:
		return "D"
	default:
		return "F"
	}
}

// Evaluate computes a deterministic 0-100 security posture score and prioritized recommendations.
func Evaluate(in Input) Report {
	p := in.Policy
	probe := in.Probe
	if probe == nil {
		probe = LiveProbe{}
	}
	var checks []CheckResult
	add := func(c CheckResult) {
		checks = append(checks, c)
	}

	// --- Firewall & Protection (35 pts) ---
	if !p.DryRun {
		add(CheckResult{ID: "fw-enforce", Category: "firewall", Title: "Firewall enforcement active (dry_run=false)", Status: "pass", Points: 15, MaxPoints: 15})
	} else {
		add(CheckResult{ID: "fw-enforce", Category: "firewall", Title: "Firewall running in dry_run observe mode", Status: "warn", Points: 5, MaxPoints: 15,
			Recommendation: "Review `nlkfw replay` results, then set `dry_run: false` to actively block attackers.",
			FixHint:        "dry_run: false"})
	}

	switch p.Mode {
	case "native", "k8s_safe":
		add(CheckResult{ID: "fw-mode", Category: "firewall", Title: "Full stateful mode active (" + p.Mode + ")", Status: "pass", Points: 10, MaxPoints: 10})
	default:
		add(CheckResult{ID: "fw-mode", Category: "firewall", Title: "Coexistence mode active (" + p.Mode + ")", Status: "warn", Points: 6, MaxPoints: 10,
			Recommendation: "Acceptable alongside ufw/firewalld/CSF/Windows AD; ensure inbound allowlist covers only required ports."})
	}

	if p.Limits.SynFlood.Enabled || len(p.Limits.PortFlood) > 0 || len(p.Limits.ConnLimit) > 0 {
		add(CheckResult{ID: "fw-limits", Category: "firewall", Title: "Flood/connection rate limits enabled", Status: "pass", Points: 10, MaxPoints: 10})
	} else {
		add(CheckResult{ID: "fw-limits", Category: "firewall", Title: "No SYN/port flood or connlimit rules configured", Status: "warn", Points: 2, MaxPoints: 10,
			Recommendation: "Enable synflood, portflood (SSH/HTTP), and per-IP connlimit protections.",
			FixHint:        "limits.synflood.enabled: true"})
	}

	// --- Supply-Chain & Policy Integrity (30 pts) ---
	soakOK := false
	if p.Updates.Binary.SoakPeriod != "" {
		if d, err := time.ParseDuration(p.Updates.Binary.SoakPeriod); err == nil && d >= 24*time.Hour {
			soakOK = true
		}
	}
	if soakOK {
		add(CheckResult{ID: "sc-soak", Category: "supply_chain", Title: "Binary update soak period >= 24h (" + p.Updates.Binary.SoakPeriod + ")", Status: "pass", Points: 10, MaxPoints: 10})
	} else {
		add(CheckResult{ID: "sc-soak", Category: "supply_chain", Title: "Short or unset binary update soak period", Status: "fail", Points: 0, MaxPoints: 10,
			Recommendation: "Keep `updates.binary.soak_period` at 72h (minimum 24h) to absorb compromised upstream releases.",
			FixHint:        "updates.binary.soak_period: 72h"})
	}

	if !p.Updates.Binary.AllowEmergencyBypass {
		add(CheckResult{ID: "sc-bypass", Category: "supply_chain", Title: "Emergency soak bypass disabled", Status: "pass", Points: 5, MaxPoints: 5})
	} else {
		add(CheckResult{ID: "sc-bypass", Category: "supply_chain", Title: "Emergency soak bypass enabled", Status: "warn", Points: 2, MaxPoints: 5,
			Recommendation: "Disable `allow_emergency_bypass` unless explicitly required for incident response."})
	}

	if !in.CsgetActive {
		add(CheckResult{ID: "sc-csget", Category: "supply_chain", Title: "No unverified legacy CSF csget auto-updater active", Status: "pass", Points: 5, MaxPoints: 5})
	} else {
		add(CheckResult{ID: "sc-csget", Category: "supply_chain", Title: "Legacy CSF csget auto-updater is active", Status: "fail", Points: 0, MaxPoints: 5,
			Recommendation: "Disable CSF AUTO_UPDATES/csget cron to prevent unverified single-source code execution.",
			FixHint:        "Set AUTO_UPDATES = \"0\" in /etc/csf/csf.conf"})
	}

	if !p.API.Enabled {
		add(CheckResult{ID: "api-lock", Category: "supply_chain", Title: "Remote management API disabled (local IPC only)", Status: "pass", Points: 10, MaxPoints: 10})
	} else if len(p.API.AllowedIPs) > 0 && p.API.TLSCertFile != "" && p.API.TLSKeyFile != "" {
		add(CheckResult{ID: "api-lock", Category: "supply_chain", Title: "Remote API enabled with TLS 1.3 and peer IP allowlist", Status: "pass", Points: 10, MaxPoints: 10})
	} else {
		add(CheckResult{ID: "api-lock", Category: "supply_chain", Title: "Remote API missing TLS or IP allowlist", Status: "fail", Points: 0, MaxPoints: 10,
			Recommendation: "Configure TLS cert/key and explicit `api.allowed_ips` before exposing the remote API."})
	}

	// --- Runtime, Docker & CVE Hygiene (25 pts) ---
	critCount, highCount, eolPHP := 0, 0, 0
	for _, f := range in.Findings {
		if f.ID == "PHP-EOL" {
			eolPHP++
		}
		switch f.Severity {
		case "critical":
			critCount++
		case "high":
			highCount++
		}
	}
	if critCount == 0 && highCount == 0 {
		add(CheckResult{ID: "cve-clean", Category: "cve_runtime", Title: "No critical/high CVE findings matched", Status: "pass", Points: 15, MaxPoints: 15})
	} else if critCount == 0 {
		pts := 10 - highCount*2
		if pts < 4 {
			pts = 4
		}
		add(CheckResult{ID: "cve-clean", Category: "cve_runtime", Title: "High-severity CVE advisories require review/update", Status: "warn", Points: pts, MaxPoints: 15,
			Recommendation: "Run `nlkfw advisory check` and upgrade affected packages (or verify distro backports)."})
	} else {
		add(CheckResult{ID: "cve-clean", Category: "cve_runtime", Title: "Critical CVE advisories detected on host", Status: "fail", Points: 0, MaxPoints: 15,
			Recommendation: "Immediately patch critical CVEs reported by `nlkfw advisory check`."})
	}

	if eolPHP == 0 {
		add(CheckResult{ID: "php-eol", Category: "cve_runtime", Title: "No End-of-Life PHP branches (<=8.1) detected", Status: "pass", Points: 5, MaxPoints: 5})
	} else {
		add(CheckResult{ID: "php-eol", Category: "cve_runtime", Title: "End-of-Life PHP branch detected (virtual-patch tightening active)", Status: "fail", Points: 0, MaxPoints: 5,
			Recommendation: "Migrate sites off PHP <= 8.1 to PHP 8.3/8.4 and remove unused legacy PHP binaries."})
	}

	if !in.Docker.Detected || (len(in.Docker.Bridges) == 0 && len(in.Docker.Subnets) == 0) || len(in.Docker.Subnets) > 0 {
		add(CheckResult{ID: "docker-safe", Category: "cve_runtime", Title: "Container networking safely protected", Status: "pass", Points: 5, MaxPoints: 5})
	} else {
		add(CheckResult{ID: "docker-safe", Category: "cve_runtime", Title: "Docker detected without discovered subnet protections", Status: "warn", Points: 2, MaxPoints: 5,
			Recommendation: "Verify Docker bridge interfaces and `/etc/docker/daemon.json` permissions."})
	}

	// --- OS Hardening (10 pts, Linux sshd best-effort) ---
	if sshdCfg, ok := probe.ReadFile("/etc/ssh/sshd_config"); ok {
		rootDisabled, passDisabled := parseSSHHardening(sshdCfg)
		if rootDisabled {
			add(CheckResult{ID: "ssh-root", Category: "os_hardening", Title: "SSH PermitRootLogin disabled", Status: "pass", Points: 5, MaxPoints: 5})
		} else {
			add(CheckResult{ID: "ssh-root", Category: "os_hardening", Title: "SSH PermitRootLogin not explicitly disabled", Status: "warn", Points: 2, MaxPoints: 5,
				Recommendation: "Set `PermitRootLogin no` (or `prohibit-password`) in /etc/ssh/sshd_config.",
				FixHint:        "PermitRootLogin no"})
		}
		if passDisabled {
			add(CheckResult{ID: "ssh-pass", Category: "os_hardening", Title: "SSH PasswordAuthentication disabled (key-only)", Status: "pass", Points: 5, MaxPoints: 5})
		} else {
			add(CheckResult{ID: "ssh-pass", Category: "os_hardening", Title: "SSH password login appears allowed", Status: "warn", Points: 2, MaxPoints: 5,
				Recommendation: "Prefer SSH keys and set `PasswordAuthentication no` in /etc/ssh/sshd_config.",
				FixHint:        "PasswordAuthentication no"})
		}
	} else {
		add(CheckResult{ID: "os-baseline", Category: "os_hardening", Title: "OS SSH hardening check skipped (file unavailable)", Status: "pass", Points: 10, MaxPoints: 10})
	}
	if _, rebootPending := probe.ReadFile("/var/run/reboot-required"); rebootPending {
		add(CheckResult{ID: "os-reboot", Category: "os_hardening", Title: "Kernel/security update reboot pending", Status: "warn", Points: 0, MaxPoints: 5,
			Recommendation: "Schedule a maintenance reboot to activate updated kernel/system libraries."})
	}
	for _, sc := range hardening.CheckSysctl(probe) {
		if sc.OK {
			add(CheckResult{ID: "sysctl-" + sc.Key, Category: "os_hardening", Title: "Kernel " + sc.Key + "=" + sc.Current, Status: "pass", Points: 2, MaxPoints: 2})
		} else {
			add(CheckResult{ID: "sysctl-" + sc.Key, Category: "os_hardening", Title: "Kernel " + sc.Key + "=" + sc.Current + " (weak)", Status: "warn", Points: 0, MaxPoints: 2,
				Recommendation: sc.Recommendation, FixHint: sc.FixCmd})
		}
	}
	if _, isLive := probe.(LiveProbe); isLive {
		exposed := tlscheck.ScanLiveExposedPorts()
		if len(exposed) == 0 {
			add(CheckResult{ID: "net-exposed-db", Category: "os_hardening", Title: "No sensitive DB/cache/Docker API ports bound to wildcard", Status: "pass", Points: 5, MaxPoints: 5})
		} else {
			add(CheckResult{ID: "net-exposed-db", Category: "os_hardening", Title: "Sensitive database/cache/Docker port bound to public wildcard", Status: "fail", Points: 0, MaxPoints: 5,
				Recommendation: "Run `osfw tls ports` and bind exposed services to 127.0.0.1 or restrict via firewall."})
		}
		pf := persist.ScanLive()
		if len(pf) == 0 {
			add(CheckResult{ID: "os-persist", Category: "os_hardening", Title: "No suspicious persistence or /tmp executables detected", Status: "pass", Points: 5, MaxPoints: 5})
		} else {
			add(CheckResult{ID: "os-persist", Category: "os_hardening", Title: "Suspicious persistence/staging artifact detected", Status: "fail", Points: 0, MaxPoints: 5,
				Recommendation: "Run `osfw persist check` and review flagged cron/systemd/authorized_keys/temp files."})
		}
	}

	rep := Report{Checks: checks}
	for _, c := range checks {
		rep.Score += c.Points
		rep.MaxScore += c.MaxPoints
		switch c.Status {
		case "pass":
			rep.Passed++
		case "warn":
			rep.Warnings++
		case "fail":
			rep.Failed++
		}
		if c.Recommendation != "" {
			rep.Recommendations = append(rep.Recommendations, c.Recommendation)
		}
	}
	if rep.MaxScore > 0 {
		rep.Percent = (rep.Score * 100) / rep.MaxScore
	}
	rep.Grade = gradeFor(rep.Percent)
	return rep
}

func parseSSHHardening(cfg string) (rootDisabled, passDisabled bool) {
	for _, line := range strings.Split(cfg, "\n") {
		trim := strings.TrimSpace(line)
		if trim == "" || strings.HasPrefix(trim, "#") {
			continue
		}
		fields := strings.Fields(trim)
		if len(fields) < 2 {
			continue
		}
		k := strings.ToLower(fields[0])
		v := strings.ToLower(fields[1])
		if k == "permitrootlogin" && (v == "no" || v == "prohibit-password") {
			rootDisabled = true
		}
		if k == "passwordauthentication" && v == "no" {
			passDisabled = true
		}
	}
	return
}
