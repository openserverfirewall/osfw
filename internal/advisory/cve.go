package advisory

import (
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/openserverfirewall/osfw/internal/inventory"
)

const DefaultMaxVulnerabilities = 20000

// VulnerabilityRule is a pure-data version-range CVE rule decoded from a signed/validated feed.
type VulnerabilityRule struct {
	ID         string   `json:"id"`
	Component  string   `json:"component"`
	Severity   string   `json:"severity"`             // "critical" | "high" | "medium" | "low"
	Introduced string   `json:"introduced,omitempty"` // inclusive lower bound (empty = any < Fixed)
	Fixed      string   `json:"fixed"`                // exclusive upper bound (first patched version)
	CVSS       float64  `json:"cvss,omitempty"`
	Summary    string   `json:"summary"`
	References []string `json:"references,omitempty"`
	Source     string   `json:"source,omitempty"` // e.g. "builtin", "nvd", "osv", "trustwall-feed"
	Backport   bool     `json:"backport,omitempty"`
}

type compiledVuln struct {
	rule       VulnerabilityRule
	introduced inventory.Semver
	hasIntro   bool
	fixed      inventory.Semver
}

func defaultVulnerabilities() []VulnerabilityRule {
	return []VulnerabilityRule{
		// PHP (active & EoL branches — CVE-2024-4577 PHP-CGI argument injection RCE)
		{
			ID: "CVE-2024-4577", Component: "php", Severity: "critical",
			Introduced: "8.1.0", Fixed: "8.1.29", CVSS: 9.8,
			Summary:    "PHP-CGI argument injection (RCE on Windows/Best-Fit locales). Upgrade PHP 8.1 or migrate to 8.3/8.4.",
			References: []string{"https://nvd.nist.gov/vuln/detail/CVE-2024-4577"}, Source: "builtin",
		},
		{
			ID: "CVE-2024-4577", Component: "php", Severity: "critical",
			Introduced: "8.2.0", Fixed: "8.2.20", CVSS: 9.8,
			Summary:    "PHP-CGI argument injection (RCE on Windows/Best-Fit locales). Upgrade PHP 8.2 to >= 8.2.20.",
			References: []string{"https://nvd.nist.gov/vuln/detail/CVE-2024-4577"}, Source: "builtin",
		},
		{
			ID: "CVE-2024-4577", Component: "php", Severity: "critical",
			Introduced: "8.3.0", Fixed: "8.3.8", CVSS: 9.8,
			Summary:    "PHP-CGI argument injection (RCE on Windows/Best-Fit locales). Upgrade PHP 8.3 to >= 8.3.8.",
			References: []string{"https://nvd.nist.gov/vuln/detail/CVE-2024-4577"}, Source: "builtin",
		},
		// Apache HTTP Server
		{
			ID: "CVE-2021-41773/42013", Component: "apache", Severity: "critical",
			Introduced: "2.4.49", Fixed: "2.4.51", CVSS: 9.8,
			Summary:    "Apache 2.4.49/2.4.50 path traversal and RCE; upgrade immediately.",
			References: []string{"https://nvd.nist.gov/vuln/detail/CVE-2021-41773"}, Source: "builtin", Backport: true,
		},
		{
			ID: "CVE-2024-38476", Component: "apache", Severity: "high",
			Introduced: "2.4.0", Fixed: "2.4.60", CVSS: 9.8,
			Summary:    "Apache HTTP Server mod_proxy backend SSRF / source disclosure; verify distro patch or upgrade >= 2.4.60.",
			References: []string{"https://nvd.nist.gov/vuln/detail/CVE-2024-38476"}, Source: "builtin", Backport: true,
		},
		// Nginx
		{
			ID: "CVE-2023-44487", Component: "nginx", Severity: "high",
			Introduced: "1.9.5", Fixed: "1.25.3", CVSS: 7.5,
			Summary:    "HTTP/2 Rapid Reset DoS; verify distro patch or upgrade Nginx >= 1.25.3 / 1.24.x patched.",
			References: []string{"https://nvd.nist.gov/vuln/detail/CVE-2023-44487"}, Source: "builtin", Backport: true,
		},
		// OpenSSH (regreSSHion)
		{
			ID: "CVE-2024-6387", Component: "openssh", Severity: "high",
			Introduced: "8.5.0", Fixed: "9.8.0", CVSS: 8.1,
			Summary:    "OpenSSH regreSSHion signal-handler race condition (RCE). Verify distro backport or upgrade >= 9.8p1.",
			References: []string{"https://nvd.nist.gov/vuln/detail/CVE-2024-6387"}, Source: "builtin", Backport: true,
		},
		// OpenSSL
		{
			ID: "CVE-2023-0286", Component: "openssl", Severity: "high",
			Introduced: "3.0.0", Fixed: "3.0.8", CVSS: 7.4,
			Summary:    "OpenSSL X.400 address type confusion; verify distro backport or upgrade >= 3.0.8.",
			References: []string{"https://nvd.nist.gov/vuln/detail/CVE-2023-0286"}, Source: "builtin", Backport: true,
		},
		// Exim
		{
			ID: "CVE-2024-39929", Component: "exim", Severity: "high",
			Introduced: "4.90.0", Fixed: "4.97.1", CVSS: 9.1,
			Summary:    "Exim multiline RFC2231 header parsing bypass allowing executable attachment delivery.",
			References: []string{"https://nvd.nist.gov/vuln/detail/CVE-2024-39929"}, Source: "builtin", Backport: true,
		},
		// Dovecot
		{
			ID: "CVE-2022-30550", Component: "dovecot", Severity: "high",
			Introduced: "2.2.0", Fixed: "2.3.19", CVSS: 7.8,
			Summary:    "Dovecot privilege escalation via similar master/userdb passdb config; verify patch or upgrade >= 2.3.19.",
			References: []string{"https://nvd.nist.gov/vuln/detail/CVE-2022-30550"}, Source: "builtin", Backport: true,
		},
		// Redis
		{
			ID: "CVE-2024-31449", Component: "redis", Severity: "high",
			Introduced: "6.0.0", Fixed: "7.2.6", CVSS: 7.0,
			Summary:    "Redis Lua bit library stack buffer overflow; restrict network exposure and upgrade >= 7.2.6.",
			References: []string{"https://nvd.nist.gov/vuln/detail/CVE-2024-31449"}, Source: "builtin", Backport: true,
		},
		// PostgreSQL
		{
			ID: "CVE-2024-10979", Component: "postgresql", Severity: "high",
			Introduced: "15.0.0", Fixed: "15.10.0", CVSS: 8.8,
			Summary:    "PostgreSQL PL/Perl environment variable modification; verify patch or upgrade >= 15.10.",
			References: []string{"https://nvd.nist.gov/vuln/detail/CVE-2024-10979"}, Source: "builtin", Backport: true,
		},
		{
			ID: "CVE-2024-10979", Component: "postgresql", Severity: "high",
			Introduced: "16.0.0", Fixed: "16.6.0", CVSS: 8.8,
			Summary:    "PostgreSQL PL/Perl environment variable modification; verify patch or upgrade >= 16.6.",
			References: []string{"https://nvd.nist.gov/vuln/detail/CVE-2024-10979"}, Source: "builtin", Backport: true,
		},
		// MariaDB
		{
			ID: "CVE-2024-21096", Component: "mariadb", Severity: "medium",
			Introduced: "10.6.0", Fixed: "10.6.17", CVSS: 4.9,
			Summary:    "MariaDB client/mysqldump DoS vulnerability; verify patch or upgrade >= 10.6.17.",
			References: []string{"https://nvd.nist.gov/vuln/detail/CVE-2024-21096"}, Source: "builtin", Backport: true,
		},
		// Docker Engine
		{
			ID: "CVE-2024-41110", Component: "docker", Severity: "critical",
			Introduced: "25.0.0", Fixed: "27.1.1", CVSS: 10.0,
			Summary:    "Docker Engine AuthZ plugin bypass (zero-length Content-Length); upgrade Docker Engine >= 27.1.1.",
			References: []string{"https://nvd.nist.gov/vuln/detail/CVE-2024-41110"}, Source: "builtin",
		},
	}
}

func validateVulnerabilityRule(v VulnerabilityRule) (compiledVuln, error) {
	if strings.TrimSpace(v.ID) == "" || strings.TrimSpace(v.Component) == "" || strings.TrimSpace(v.Fixed) == "" {
		return compiledVuln{}, fmt.Errorf("vulnerability rule requires non-empty id, component, and fixed version")
	}
	sev := strings.ToLower(strings.TrimSpace(v.Severity))
	if !slices.Contains([]string{"critical", "high", "medium", "low"}, sev) {
		return compiledVuln{}, fmt.Errorf("vulnerability %q invalid severity %q", v.ID, v.Severity)
	}
	if v.CVSS < 0 || v.CVSS > 10 {
		return compiledVuln{}, fmt.Errorf("vulnerability %q cvss %.1f out of range 0..10", v.ID, v.CVSS)
	}
	fixed := inventory.ParseSemver(v.Fixed)
	if !fixed.Valid {
		return compiledVuln{}, fmt.Errorf("vulnerability %q invalid fixed semver %q", v.ID, v.Fixed)
	}
	cv := compiledVuln{
		rule:  v,
		fixed: fixed,
	}
	cv.rule.Component = strings.ToLower(strings.TrimSpace(v.Component))
	cv.rule.Severity = sev
	if strings.TrimSpace(v.Introduced) != "" {
		intro := inventory.ParseSemver(v.Introduced)
		if !intro.Valid {
			return compiledVuln{}, fmt.Errorf("vulnerability %q invalid introduced semver %q", v.ID, v.Introduced)
		}
		if !intro.Less(fixed) {
			return compiledVuln{}, fmt.Errorf("vulnerability %q introduced %s must be < fixed %s", v.ID, intro, fixed)
		}
		cv.introduced = intro
		cv.hasIntro = true
	}
	for _, ref := range v.References {
		u, err := url.Parse(strings.TrimSpace(ref))
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return compiledVuln{}, fmt.Errorf("vulnerability %q reference %q must be an https:// URL", v.ID, ref)
		}
	}
	return cv, nil
}

func (cv compiledVuln) matches(ver inventory.Semver) bool {
	if !ver.Valid {
		return false
	}
	// If rule targets a specific branch (e.g. PHP 8.1.0..8.1.29), avoid matching unrelated major/minor unless introduced is omitted.
	if cv.hasIntro {
		if ver.Less(cv.introduced) {
			return false
		}
		// Keep branch-scoped rules within same major.minor when fixed shares major.minor with introduced.
		if cv.introduced.Major == cv.fixed.Major && cv.introduced.Minor == cv.fixed.Minor {
			if ver.Major != cv.fixed.Major || ver.Minor != cv.fixed.Minor {
				return false
			}
		}
	}
	return ver.Less(cv.fixed)
}

// UpgradeCommand produces an actionable OS-aware update hint without running any shell commands.
func UpgradeCommand(component, osFamily string) string {
	comp := strings.ToLower(strings.TrimSpace(component))
	fam := strings.ToLower(strings.TrimSpace(osFamily))
	switch fam {
	case "debian", "ubuntu":
		pkg := mapDebianPackage(comp)
		return fmt.Sprintf("apt update && apt install --only-upgrade -y %s", pkg)
	case "rhel", "almalinux", "rocky", "centos", "cloudlinux", "oracle":
		pkg := mapRHELPackage(comp)
		return fmt.Sprintf("dnf upgrade -y %s  # verify backport: rpm -q --changelog %s", pkg, pkg)
	case "windows":
		switch comp {
		case "php":
			return "winget upgrade PHP.PHP  # or replace C:\\php with latest patched release"
		case "docker":
			return "Update Docker Desktop / Docker Engine via official installer"
		default:
			return fmt.Sprintf("Update %s to the latest patched Windows release", comp)
		}
	default:
		return fmt.Sprintf("Update %s via your OS package manager or vendor release channel", comp)
	}
}

func mapDebianPackage(comp string) string {
	switch comp {
	case "apache":
		return "apache2"
	case "openssh":
		return "openssh-server"
	case "mariadb":
		return "mariadb-server"
	case "postgresql":
		return "postgresql"
	case "redis":
		return "redis-server"
	case "dovecot":
		return "dovecot-core"
	case "docker":
		return "docker-ce"
	default:
		return comp
	}
}

func mapRHELPackage(comp string) string {
	switch comp {
	case "apache":
		return "httpd"
	case "openssh":
		return "openssh-server"
	case "mariadb":
		return "mariadb-server"
	case "postgresql":
		return "postgresql-server"
	case "dovecot":
		return "dovecot"
	case "docker":
		return "docker-ce"
	default:
		return comp
	}
}
