package osdetect

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
)

// FSProbe abstracts OS inspection so detection is 100% deterministically testable across platforms.
type FSProbe interface {
	GOOS() string
	GOARCH() string
	ReadFile(path string) (string, bool)
	Exists(path string) bool
	HasBinary(name string) bool
	Interfaces() []string
	ServiceActive(name string) bool
}

// LiveProbe inspects the real host operating system.
type LiveProbe struct{}

func (LiveProbe) GOOS() string   { return runtime.GOOS }
func (LiveProbe) GOARCH() string { return runtime.GOARCH }
func (LiveProbe) ReadFile(p string) (string, bool) {
	b, err := os.ReadFile(p)
	if err != nil {
		return "", false
	}
	return string(b), true
}
func (LiveProbe) Exists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}
func (LiveProbe) HasBinary(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}
func (LiveProbe) Interfaces() []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	out := make([]string, 0, len(ifaces))
	for _, ifc := range ifaces {
		out = append(out, ifc.Name)
	}
	return out
}
func (LiveProbe) ServiceActive(name string) bool {
	if runtime.GOOS != "linux" {
		return false
	}
	if _, err := exec.LookPath("systemctl"); err == nil {
		return exec.Command("systemctl", "is-active", "--quiet", name).Run() == nil
	}
	if _, err := exec.LookPath("rc-service"); err == nil {
		return exec.Command("rc-service", name, "status").Run() == nil
	}
	return false
}

// OSInfo describes the detected operating system, family, kernel, and init manager.
type OSInfo struct {
	ID          string `json:"id"`
	VersionID   string `json:"version_id"`
	Family      string `json:"family"`
	PrettyName  string `json:"pretty_name"`
	KernelMajor int    `json:"kernel_major"`
	KernelMinor int    `json:"kernel_minor"`
	InitSystem  string `json:"init_system"`
	Arch        string `json:"arch"`
}

// AppSource represents an auto-discovered service log stream on the host.
type AppSource struct {
	App     string `json:"app"`
	Service string `json:"service"`
	LogPath string `json:"log_path"`
	Format  string `json:"format"`
}

// HostReport summarizes detected OS, firewall conflicts, containers, recommended mode, and app logs.
type HostReport struct {
	OS                OSInfo      `json:"os"`
	DetectedFirewalls []string    `json:"detected_firewalls"`
	HasDocker         bool        `json:"has_docker"`
	HasK8s            bool        `json:"has_k8s"`
	RecommendedMode   string      `json:"recommended_mode"`
	Warnings          []string    `json:"warnings,omitempty"`
	Sources           []AppSource `json:"sources"`
}

// ParseOSRelease parses key=value pairs from /etc/os-release.
func ParseOSRelease(content string) OSInfo {
	var info OSInfo
	var idLike string
	for _, ln := range strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.HasPrefix(ln, "#") {
			continue
		}
		k, v, ok := strings.Cut(ln, "=")
		if !ok {
			continue
		}
		v = strings.Trim(strings.TrimSpace(v), `"`)
		switch k {
		case "ID":
			info.ID = strings.ToLower(v)
		case "VERSION_ID":
			info.VersionID = v
		case "PRETTY_NAME":
			info.PrettyName = v
		case "ID_LIKE":
			idLike = strings.ToLower(v)
		}
	}
	info.Family = classifyFamily(info.ID, idLike)
	return info
}

func classifyFamily(id, idLike string) string {
	switch id {
	case "ubuntu", "debian", "kali", "raspbian", "linuxmint":
		return "debian"
	case "almalinux", "rocky", "centos", "rhel", "cloudlinux", "ol", "fedora", "amzn":
		return "rhel"
	case "sles", "opensuse", "opensuse-leap", "opensuse-tumbleweed":
		return "suse"
	case "alpine":
		return "alpine"
	case "freebsd":
		return "freebsd"
	}
	if strings.Contains(idLike, "debian") || strings.Contains(idLike, "ubuntu") {
		return "debian"
	}
	if strings.Contains(idLike, "rhel") || strings.Contains(idLike, "centos") || strings.Contains(idLike, "fedora") {
		return "rhel"
	}
	if strings.Contains(idLike, "suse") {
		return "suse"
	}
	return id
}

// ParseKernelVersion extracts (major, minor) from a Linux kernel release string such as "5.14.0-427.el9.x86_64".
func ParseKernelVersion(rel string) (int, int) {
	rel = strings.TrimSpace(rel)
	parts := strings.SplitN(rel, ".", 3)
	if len(parts) < 2 {
		return 0, 0
	}
	maj, err1 := strconv.Atoi(parts[0])
	minStr := parts[1]
	for i, r := range minStr {
		if r < '0' || r > '9' {
			minStr = minStr[:i]
			break
		}
	}
	min, err2 := strconv.Atoi(minStr)
	if err1 != nil || err2 != nil {
		return 0, 0
	}
	return maj, min
}

// DetectHost inspects OS metadata, active firewalls, container runtimes, and installed app logs.
func DetectHost(p FSProbe) HostReport {
	if p == nil {
		p = LiveProbe{}
	}
	rep := HostReport{
		OS: OSInfo{Arch: p.GOARCH()},
	}

	if p.GOOS() == "windows" {
		rep.OS.ID = "windows"
		rep.OS.Family = "windows"
		rep.OS.PrettyName = "Windows Server"
		rep.OS.InitSystem = "scm"
		rep.DetectedFirewalls = []string{"windows_firewall"}
		rep.RecommendedMode = "block_only"
		rep.Sources = discoverWindowsApps(p)
		rep.Warnings = append(rep.Warnings, "Windows defaults to block_only mode to protect Active Directory/RPC dynamic ports; opt in to explicit port rules as needed.")
		return rep
	}

	if raw, ok := p.ReadFile("/etc/os-release"); ok {
		rep.OS = ParseOSRelease(raw)
		rep.OS.Arch = p.GOARCH()
	} else {
		rep.OS.ID = p.GOOS()
		rep.OS.Family = p.GOOS()
	}
	if rel, ok := p.ReadFile("/proc/sys/kernel/osrelease"); ok {
		rep.OS.KernelMajor, rep.OS.KernelMinor = ParseKernelVersion(rel)
	}

	switch {
	case p.HasBinary("systemctl"):
		rep.OS.InitSystem = "systemd"
	case p.HasBinary("rc-service"):
		rep.OS.InitSystem = "openrc"
	default:
		rep.OS.InitSystem = "unknown"
	}

	// Detect existing firewalls & container stacks.
	if isUFWEnabled(p) {
		rep.DetectedFirewalls = append(rep.DetectedFirewalls, "ufw")
	}
	if p.ServiceActive("firewalld") {
		rep.DetectedFirewalls = append(rep.DetectedFirewalls, "firewalld")
	}
	if p.Exists("/etc/csf/csf.conf") || p.HasBinary("csf") {
		rep.DetectedFirewalls = append(rep.DetectedFirewalls, "csf")
	}
	for _, ifc := range p.Interfaces() {
		l := strings.ToLower(ifc)
		if l == "docker0" || reDockerBridge.MatchString(l) {
			rep.HasDocker = true
		}
		if l == "cni0" || strings.HasPrefix(l, "flannel.") || strings.HasPrefix(l, "cali") || strings.HasPrefix(l, "cilium_") || l == "kube-ipvs0" {
			rep.HasK8s = true
		}
	}
	if p.HasBinary("docker") || p.Exists("/var/run/docker.sock") {
		rep.HasDocker = true
	}
	if p.Exists("/etc/kubernetes") || p.Exists("/etc/rancher") {
		rep.HasK8s = true
	}

	// Recommend safest mode without fighting existing host firewalls or legacy kernels.
	legacyKernel := rep.OS.KernelMajor > 0 && (rep.OS.KernelMajor < 5 || (rep.OS.KernelMajor == 5 && rep.OS.KernelMinor < 4))
	hasCSF := contains(rep.DetectedFirewalls, "csf")
	hasUFW := contains(rep.DetectedFirewalls, "ufw")
	hasFirewalld := contains(rep.DetectedFirewalls, "firewalld")

	switch {
	case hasCSF:
		rep.RecommendedMode = "csf_coexist"
	case legacyKernel || !p.HasBinary("nft"):
		rep.RecommendedMode = "iptables_legacy"
	case rep.HasK8s:
		rep.RecommendedMode = "k8s_safe"
	case hasUFW || hasFirewalld:
		rep.RecommendedMode = "block_only"
	default:
		rep.RecommendedMode = "native"
	}

	if legacyKernel {
		rep.Warnings = append(rep.Warnings, fmt.Sprintf("Kernel %d.%d is older than 5.4; using iptables_legacy/csf_coexist instead of native nftables.", rep.OS.KernelMajor, rep.OS.KernelMinor))
	}
	if hasUFW {
		rep.Warnings = append(rep.Warnings, "Active ufw detected; avoid running competing native default-deny policy without disabling ufw (use block_only mode or migrate).")
	}
	if hasFirewalld {
		rep.Warnings = append(rep.Warnings, "Active firewalld detected; avoid running competing native default-deny policy without disabling firewalld (use block_only mode or migrate).")
	}
	if hasCSF {
		rep.Warnings = append(rep.Warnings, "CSF detected; start in csf_coexist mode or run `nlkfw import csf` before switching to native.")
	}
	if rep.HasDocker {
		rep.Warnings = append(rep.Warnings, "Docker detected; nlkfw preserves DOCKER-USER and never runs flush ruleset/iptables -F.")
	}
	if rep.HasK8s {
		rep.Warnings = append(rep.Warnings, "Kubernetes/Rancher detected; use k8s_safe mode to protect Pod/Service CIDRs and CNI interfaces.")
	}

	rep.Sources = discoverLinuxApps(p)
	return rep
}

var reDockerBridge = regexp.MustCompile(`^br-[0-9a-f]{12}$`)

func isUFWEnabled(p FSProbe) bool {
	if !p.ServiceActive("ufw") {
		return false
	}
	if raw, ok := p.ReadFile("/etc/ufw/ufw.conf"); ok {
		for _, ln := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
			t := strings.ToUpper(strings.TrimSpace(ln))
			if t == "ENABLED=NO" {
				return false
			}
		}
	}
	return true
}

func contains(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}
