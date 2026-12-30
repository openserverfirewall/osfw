package inventory

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
)

var (
	reDistrib   = regexp.MustCompile(`Distrib\s+(\d+\.\d+(?:\.\d+)?)`)
	reSemver    = regexp.MustCompile(`(\d+)\.(\d+)(?:\.(\d+))?`)
	unixSysDirs = []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin", "/usr/local/sbin", "/usr/local/bin"}
)

func resolveUnixSystemBin(name string, dirs []string) string {
	if filepath.IsAbs(name) {
		return name
	}
	for _, dir := range dirs {
		cand := filepath.Join(dir, name)
		fi, err := os.Stat(cand)
		if err != nil || fi.IsDir() {
			continue
		}
		if fi.Mode()&0o111 != 0 {
			return cand
		}
	}
	return ""
}

func looksLikeErrorBanner(s string) bool {
	l := strings.ToLower(s)
	for _, needle := range []string{
		"shared libraries",
		"command not found",
		"not recognized",
		"permission denied",
		"no such file or directory",
		"cannot execute",
	} {
		if strings.Contains(l, needle) {
			return true
		}
	}
	return false
}

// Semver holds a parsed Major.Minor.Patch version.
type Semver struct {
	Major    int  `json:"major"`
	Minor    int  `json:"minor"`
	Patch    int  `json:"patch"`
	HasPatch bool `json:"has_patch"`
	Valid    bool `json:"valid"`
}

func (v Semver) String() string {
	if !v.Valid {
		return ""
	}
	if v.HasPatch {
		return fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Patch)
	}
	return fmt.Sprintf("%d.%d", v.Major, v.Minor)
}

// Less reports whether v < other.
func (v Semver) Less(other Semver) bool {
	if v.Major != other.Major {
		return v.Major < other.Major
	}
	if v.Minor != other.Minor {
		return v.Minor < other.Minor
	}
	return v.Patch < other.Patch
}

// ParseSemver extracts a semantic version from messy CLI version banners without panicking.
func ParseSemver(banner string) Semver {
	// Prefer MariaDB's "Distrib X.Y.Z" over the MySQL protocol compat "Ver 15.1".
	if m := reDistrib.FindStringSubmatch(banner); len(m) == 2 {
		return ParseSemver(m[1])
	}
	m := reSemver.FindStringSubmatch(banner)
	if len(m) < 3 {
		return Semver{}
	}
	maj, e1 := strconv.Atoi(m[1])
	min, e2 := strconv.Atoi(m[2])
	if e1 != nil || e2 != nil {
		return Semver{}
	}
	sv := Semver{Major: maj, Minor: min, Valid: true}
	if len(m) >= 4 && m[3] != "" {
		if p, err := strconv.Atoi(m[3]); err == nil {
			sv.Patch = p
			sv.HasPatch = true
		}
	}
	return sv
}

// Component describes one discovered server runtime/service and its parsed version.
type Component struct {
	Name    string `json:"name"`
	Version Semver `json:"version"`
	Raw     string `json:"raw,omitempty"`
	Binary  string `json:"binary"`
}

// Probe abstracts host binary scanning for deterministic cross-platform tests.
type Probe interface {
	FindPHPBinaries() []string
	RunVersion(bin string, args ...string) (string, bool)
}

// LiveProbe scans standard Multi-PHP paths (DirectAdmin, cPanel, Remi, Ubuntu/Debian) and PATH binaries.
type LiveProbe struct{}

func (LiveProbe) FindPHPBinaries() []string {
	var patterns []string
	if runtime.GOOS == "windows" {
		patterns = []string{
			`C:\php\php.exe`,
			`C:\tools\php*\php.exe`,
			`C:\Program Files\PHP\*\php.exe`,
			`C:\xampp\php\php.exe`,
			`C:\wamp64\bin\php\php*\php.exe`,
		}
	} else {
		patterns = []string{
			"/usr/bin/php",
			"/usr/bin/php[0-9].[0-9]",
			"/usr/local/php*/bin/php",
			"/usr/local/lsws/lsphp*/bin/php",
			"/opt/cpanel/ea-php*/root/usr/bin/php",
			"/opt/plesk/php/*/bin/php",
			"/opt/alt/php*/usr/bin/php",
			"/opt/remi/php*/root/usr/bin/php",
		}
	}
	var out []string
	seenReal := make(map[string]bool)
	for _, pat := range patterns {
		matches, err := filepath.Glob(pat)
		if err != nil {
			continue
		}
		for _, m := range matches {
			real := m
			if rp, err := filepath.EvalSymlinks(m); err == nil {
				real = rp
			}
			if seenReal[real] {
				continue
			}
			seenReal[real] = true
			if !slices.Contains(out, m) {
				out = append(out, m)
			}
		}
	}
	return out
}

func (LiveProbe) RunVersion(bin string, args ...string) (string, bool) {
	resolved := bin
	if !filepath.IsAbs(bin) {
		if runtime.GOOS != "windows" {
			// On Unix, NEVER execute bare binary names from inherited PATH (PATH-hijack protection).
			resolved = resolveUnixSystemBin(bin, unixSysDirs)
			if resolved == "" {
				return "", false
			}
		} else {
			rp, err := exec.LookPath(bin)
			if err != nil {
				return "", false
			}
			resolved = rp
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, resolved, args...).CombinedOutput()
	if err != nil && len(out) == 0 {
		return "", false
	}
	s := strings.TrimSpace(string(out))
	if s == "" || looksLikeErrorBanner(s) {
		return "", false
	}
	// Keep only first line to keep reports compact.
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = strings.TrimSpace(s[:i])
	}
	return s, true
}

type svcCmd struct {
	name   string
	bin    string
	args   []string
	banner *regexp.Regexp
}

var (
	rePHPBanner = regexp.MustCompile(`(?i)^php\s+\d`)
	standardServices = []svcCmd{
		{name: "nginx", bin: "nginx", args: []string{"-v"}, banner: regexp.MustCompile(`(?i)^nginx\s+version:\s+nginx/`)},
		{name: "apache", bin: "httpd", args: []string{"-v"}, banner: regexp.MustCompile(`(?i)^server\s+version:\s+apache/`)},
		{name: "apache", bin: "apache2", args: []string{"-v"}, banner: regexp.MustCompile(`(?i)^server\s+version:\s+apache/`)},
		{name: "caddy", bin: "caddy", args: []string{"version"}, banner: regexp.MustCompile(`(?i)^v?\d+\.\d+`)},
		{name: "openssh", bin: "sshd", args: []string{"-V"}, banner: regexp.MustCompile(`(?i)^openssh_`)},
		{name: "openssl", bin: "openssl", args: []string{"version"}, banner: regexp.MustCompile(`(?i)^openssl\s+\d`)},
		{name: "exim", bin: "exim", args: []string{"-bV"}, banner: regexp.MustCompile(`(?i)^exim\s+version`)},
		{name: "postfix", bin: "postconf", args: []string{"mail_version"}, banner: regexp.MustCompile(`(?i)mail_version\s*=\s*\d`)},
		{name: "dovecot", bin: "dovecot", args: []string{"--version"}, banner: regexp.MustCompile(`^\d+\.\d+`)},
		{name: "mariadb", bin: "mariadb", args: []string{"--version"}, banner: regexp.MustCompile(`(?i)(?:mysql|mariadb|distrib)`)},
		{name: "mysql", bin: "mysql", args: []string{"--version"}, banner: regexp.MustCompile(`(?i)(?:mysql|mariadb|distrib)`)},
		{name: "postgresql", bin: "postgres", args: []string{"--version"}, banner: regexp.MustCompile(`(?i)^postgres\s+\(postgresql\)`)},
		{name: "redis", bin: "redis-server", args: []string{"--version"}, banner: regexp.MustCompile(`(?i)^redis\s+server`)},
		{name: "docker", bin: "docker", args: []string{"--version"}, banner: regexp.MustCompile(`(?i)^docker\s+version`)},
	}
)

// Scan enumerates installed PHP versions and major web/mail/db/SSH services.
func Scan(p Probe) []Component {
	if p == nil {
		p = LiveProbe{}
	}
	var out []Component
	seenPHP := make(map[string]bool)
	for _, phpBin := range p.FindPHPBinaries() {
		raw, ok := p.RunVersion(phpBin, "-v")
		if !ok || looksLikeErrorBanner(raw) || !rePHPBanner.MatchString(raw) {
			continue
		}
		sv := ParseSemver(raw)
		if !sv.Valid {
			continue
		}
		real := phpBin
		if rp, err := filepath.EvalSymlinks(phpBin); err == nil {
			real = rp
		}
		key := real + "|" + sv.String()
		if seenPHP[key] {
			continue
		}
		seenPHP[key] = true
		out = append(out, Component{
			Name:    "php",
			Version: sv,
			Raw:     raw,
			Binary:  phpBin,
		})
	}
	seenSvc := make(map[string]bool)
	for _, sc := range standardServices {
		raw, ok := p.RunVersion(sc.bin, sc.args...)
		if !ok || looksLikeErrorBanner(raw) {
			continue
		}
		if sc.banner != nil && !sc.banner.MatchString(raw) {
			continue
		}
		sv := ParseSemver(raw)
		if !sv.Valid {
			continue
		}
		name := sc.name
		if (sc.name == "mysql" || sc.name == "mariadb") && strings.Contains(strings.ToLower(raw), "mariadb") {
			name = "mariadb"
		}
		dedupKey := name + "|" + sv.String()
		if seenSvc[dedupKey] {
			continue
		}
		seenSvc[dedupKey] = true
		out = append(out, Component{
			Name:    name,
			Version: sv,
			Raw:     raw,
			Binary:  sc.bin,
		})
	}
	return out
}
