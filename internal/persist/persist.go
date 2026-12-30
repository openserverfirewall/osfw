package persist

import (
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// Finding describes one suspicious persistence or staging artifact.
type Finding struct {
	Category string `json:"category"` // cron | systemd | authorized_keys | staging_exec
	Severity string `json:"severity"` // high | critical | medium
	Path     string `json:"path"`
	Line     int    `json:"line,omitempty"`
	Detail   string `json:"detail"`
}

type rule struct {
	needle   string
	severity string
	detail   string
}

var suspiciousCmdRules = []rule{
	{needle: "| sh", severity: "critical", detail: "piped execution into sh"},
	{needle: "|sh", severity: "critical", detail: "piped execution into sh"},
	{needle: "| bash", severity: "critical", detail: "piped execution into bash"},
	{needle: "|bash", severity: "critical", detail: "piped execution into bash"},
	{needle: "/dev/tcp/", severity: "critical", detail: "bash reverse shell redirection"},
	{needle: "nc -e", severity: "critical", detail: "netcat reverse shell flag"},
	{needle: "ncat -e", severity: "critical", detail: "ncat reverse shell flag"},
	{needle: "base64 -d", severity: "high", detail: "encoded payload execution pattern"},
	{needle: "base64 --decode", severity: "high", detail: "encoded payload execution pattern"},
	{needle: "ld_preload=", severity: "high", detail: "LD_PRELOAD hijacking variable"},
	{needle: "/tmp/", severity: "medium", detail: "execution/reference inside /tmp"},
	{needle: "/dev/shm/", severity: "high", detail: "execution/reference inside /dev/shm"},
}

// InspectText scans a cron, systemd unit, or authorized_keys file content for persistence risks.
func InspectText(category, path, content string) []Finding {
	var out []Finding
	for idx, raw := range strings.Split(content, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		lower := strings.ToLower(line)
		if category == "authorized_keys" {
			if strings.Contains(lower, "command=") {
				out = append(out, Finding{
					Category: category,
					Severity: "high",
					Path:     path,
					Line:     idx + 1,
					Detail:   "forced command= option present in authorized_keys",
				})
			}
			continue
		}
		for _, r := range suspiciousCmdRules {
			if strings.Contains(lower, r.needle) {
				out = append(out, Finding{
					Category: category,
					Severity: r.severity,
					Path:     path,
					Line:     idx + 1,
					Detail:   r.detail,
				})
				break
			}
		}
	}
	return out
}

// ScanStagingDir checks a world-writable temp dir for regular executable files (non-recursive depth 2).
func ScanStagingDir(dir string) []Finding {
	var out []Finding
	entries, err := os.ReadDir(dir)
	if err != nil {
		return out
	}
	for _, de := range entries {
		if de.Type()&fs.ModeSymlink != 0 || de.IsDir() {
			continue
		}
		info, err := de.Info()
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		if runtime.GOOS != "windows" && info.Mode().Perm()&0111 != 0 {
			out = append(out, Finding{
				Category: "staging_exec",
				Severity: "high",
				Path:     filepath.Join(dir, de.Name()),
				Detail:   "executable file placed in world-writable temp directory",
			})
		}
	}
	return out
}

// ScanLive inspects standard Linux persistence paths and temp staging directories (read-only).
func ScanLive() []Finding {
	var out []Finding
	if runtime.GOOS == "windows" {
		return out
	}
	for _, d := range []string{"/tmp", "/var/tmp", "/dev/shm"} {
		out = append(out, ScanStagingDir(d)...)
	}
	for _, cf := range []string{"/etc/crontab"} {
		if raw, err := os.ReadFile(cf); err == nil {
			out = append(out, InspectText("cron", cf, string(raw))...)
		}
	}
	for _, cd := range []string{"/etc/cron.d", "/var/spool/cron/crontabs"} {
		if entries, err := os.ReadDir(cd); err == nil {
			for _, de := range entries {
				if de.IsDir() {
					continue
				}
				p := filepath.Join(cd, de.Name())
				if raw, err := os.ReadFile(p); err == nil {
					out = append(out, InspectText("cron", p, string(raw))...)
				}
			}
		}
	}
	for _, sd := range []string{"/etc/systemd/system"} {
		if entries, err := os.ReadDir(sd); err == nil {
			for _, de := range entries {
				if de.IsDir() || !strings.HasSuffix(de.Name(), ".service") {
					continue
				}
				p := filepath.Join(sd, de.Name())
				if raw, err := os.ReadFile(p); err == nil {
					out = append(out, InspectText("systemd", p, string(raw))...)
				}
			}
		}
	}
	for _, ak := range []string{"/root/.ssh/authorized_keys"} {
		if raw, err := os.ReadFile(ak); err == nil {
			out = append(out, InspectText("authorized_keys", ak, string(raw))...)
		}
	}
	return out
}
