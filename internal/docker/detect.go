package docker

import (
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"

	"github.com/snowsoft/trustwall/pkg/protocol"
)

var reDockerBridge = regexp.MustCompile(`^br-[0-9a-f]{12}$`)

// Probe abstracts host inspection for deterministic cross-platform testing.
type Probe interface {
	ReadFile(path string) (string, bool)
	Exists(path string) bool
	HasBinary(name string) bool
	Interfaces() []string
}

// LiveProbe inspects the real host for Docker configuration and bridge interfaces.
type LiveProbe struct{}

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
func (LiveProbe) HasBinary(n string) bool {
	_, err := exec.LookPath(n)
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

// Info captures discovered Docker bridges and subnets that must never be blocked outbound.
type Info struct {
	Detected bool           `json:"detected"`
	Bridges  []string       `json:"bridges,omitempty"`
	Subnets  []netip.Prefix `json:"subnets,omitempty"`
}

// Detect discovers Docker bridges (`docker0`, `br-<12hex>`) and subnets from `/etc/docker/daemon.json`
// with zero manual configuration required.
func Detect(p Probe) Info {
	if p == nil {
		p = LiveProbe{}
	}
	var info Info
	for _, rawIfc := range p.Interfaces() {
		name := strings.ToLower(strings.TrimSpace(rawIfc))
		if name == "docker0" || reDockerBridge.MatchString(name) {
			info.Detected = true
			if !slices.Contains(info.Bridges, rawIfc) {
				info.Bridges = append(info.Bridges, rawIfc)
			}
		}
	}
	if p.HasBinary("docker") || p.Exists("/var/run/docker.sock") || p.Exists("/etc/docker/daemon.json") {
		info.Detected = true
	}
	if !info.Detected {
		return info
	}

	addSubnet := func(raw string) {
		pref, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil {
			return
		}
		cp, err := protocol.CanonicalPrefix(pref)
		if err != nil {
			return
		}
		if !slices.Contains(info.Subnets, cp) {
			info.Subnets = append(info.Subnets, cp)
		}
	}

	// Default Docker bridge subnet (always preserved when Docker is present).
	addSubnet("172.17.0.0/16")

	if raw, ok := p.ReadFile("/etc/docker/daemon.json"); ok {
		var cfg struct {
			BIP                 string `json:"bip"`
			FixedCIDRV6         string `json:"fixed-cidr-v6"`
			DefaultAddressPools []struct {
				Base string `json:"base"`
				Size int    `json:"size"`
			} `json:"default-address-pools"`
		}
		if err := json.Unmarshal([]byte(raw), &cfg); err == nil {
			if cfg.BIP != "" {
				addSubnet(cfg.BIP)
			}
			if cfg.FixedCIDRV6 != "" {
				addSubnet(cfg.FixedCIDRV6)
			}
			for _, pool := range cfg.DefaultAddressPools {
				if pool.Base != "" {
					addSubnet(pool.Base)
				}
			}
		}
	}
	return info
}
