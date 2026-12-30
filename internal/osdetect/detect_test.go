package osdetect

import (
	"slices"
	"strings"
	"testing"
)

type fakeProbe struct {
	goos     string
	arch     string
	files    map[string]string
	bins     map[string]bool
	ifaces   []string
	services map[string]bool
}

func (f fakeProbe) GOOS() string                 { return f.goos }
func (f fakeProbe) GOARCH() string               { return f.arch }
func (f fakeProbe) ReadFile(p string) (string, bool) { v, ok := f.files[p]; return v, ok }
func (f fakeProbe) Exists(p string) bool         { _, ok := f.files[p]; return ok }
func (f fakeProbe) HasBinary(name string) bool   { return f.bins[name] }
func (f fakeProbe) Interfaces() []string         { return f.ifaces }
func (f fakeProbe) ServiceActive(n string) bool  { return f.services[n] }

func TestDetectHostUbuntuWithUFW(t *testing.T) {
	rep := DetectHost(fakeProbe{
		goos: "linux", arch: "amd64",
		files: map[string]string{
			"/etc/os-release":          "ID=ubuntu\nVERSION_ID=\"24.04\"\nPRETTY_NAME=\"Ubuntu 24.04 LTS\"\n",
			"/proc/sys/kernel/osrelease": "6.8.0-45-generic\n",
			"/var/log/auth.log":        "",
			"/var/log/nginx/error.log": "",
			"/var/log/mail.log":        "",
		},
		bins:     map[string]bool{"systemctl": true, "nft": true, "ufw": true},
		services: map[string]bool{"ufw": true},
	})
	if rep.OS.Family != "debian" || rep.OS.InitSystem != "systemd" {
		t.Fatalf("unexpected OS: %+v", rep.OS)
	}
	if !slices.Contains(rep.DetectedFirewalls, "ufw") {
		t.Fatalf("expected ufw detected, got %v", rep.DetectedFirewalls)
	}
	if !strings.Contains(strings.ToLower(strings.Join(rep.Warnings, "\n")), "ufw") {
		t.Fatalf("expected ufw conflict warning, got %v", rep.Warnings)
	}
	if len(rep.Sources) < 3 {
		t.Fatalf("expected >= 3 discovered log sources, got %+v", rep.Sources)
	}
}

func TestDetectHostAlmaLinuxDirectAdminAndFirewalldDocker(t *testing.T) {
	rep := DetectHost(fakeProbe{
		goos: "linux", arch: "amd64",
		files: map[string]string{
			"/etc/os-release":                "ID=\"almalinux\"\nVERSION_ID=\"9.4\"\nPRETTY_NAME=\"AlmaLinux 9.4\"\n",
			"/proc/sys/kernel/osrelease":     "5.14.0-427.el9.x86_64\n",
			"/var/log/secure":                "",
			"/var/log/directadmin/login.log": "",
			"/var/log/maillog":               "",
			"/var/log/httpd/modsec_audit.log": "",
		},
		bins:     map[string]bool{"systemctl": true, "nft": true, "firewalld": true, "docker": true},
		ifaces:   []string{"eth0", "docker0"},
		services: map[string]bool{"firewalld": true},
	})
	if rep.OS.Family != "rhel" || !rep.HasDocker {
		t.Fatalf("unexpected report: %+v", rep)
	}
	joined := strings.ToLower(strings.Join(rep.Warnings, "\n"))
	if !strings.Contains(joined, "firewalld") || !strings.Contains(joined, "docker") {
		t.Fatalf("expected firewalld and docker warnings, got:\n%s", joined)
	}
}

func TestDetectHostCentOS7LegacyKernel(t *testing.T) {
	rep := DetectHost(fakeProbe{
		goos: "linux", arch: "amd64",
		files: map[string]string{
			"/etc/os-release":            "ID=\"centos\"\nVERSION_ID=\"7\"\nPRETTY_NAME=\"CentOS Linux 7\"\n",
			"/proc/sys/kernel/osrelease": "3.10.0-1160.el7.x86_64\n",
			"/var/log/secure":            "",
		},
		bins: map[string]bool{"systemctl": true, "iptables": true, "ipset": true},
	})
	if rep.RecommendedMode != "iptables_legacy" {
		t.Fatalf("expected iptables_legacy for CentOS 7 kernel 3.10, got %q", rep.RecommendedMode)
	}
	if !strings.Contains(strings.Join(rep.Warnings, "\n"), "5.4") {
		t.Fatalf("expected legacy kernel < 5.4 warning, got %v", rep.Warnings)
	}
}

func TestDetectHostAlpineOpenRCAndWindows(t *testing.T) {
	alp := DetectHost(fakeProbe{
		goos: "linux", arch: "arm64",
		files: map[string]string{
			"/etc/os-release":            "ID=alpine\nVERSION_ID=3.20\nPRETTY_NAME=\"Alpine Linux 3.20\"\n",
			"/proc/sys/kernel/osrelease": "6.6.30-0-lts\n",
		},
		bins: map[string]bool{"rc-service": true, "nft": true},
	})
	if alp.OS.Family != "alpine" || alp.OS.InitSystem != "openrc" {
		t.Fatalf("unexpected Alpine report: %+v", alp.OS)
	}

	win := DetectHost(fakeProbe{goos: "windows", arch: "amd64"})
	if win.OS.Family != "windows" || win.OS.InitSystem != "scm" || win.RecommendedMode != "block_only" {
		t.Fatalf("unexpected Windows report: %+v", win)
	}
}
