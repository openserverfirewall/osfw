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

	"github.com/openserverfirewall/osfw/pkg/protocol"
)

var reDockerBridge = regexp.MustCompile(`^br-[0-9a-f]{12}$`)

// Probe abstracts host inspection for deterministic cross-platform testing.
type Probe interface {
	ReadFile(path string) (string, bool)
	Exists(path string) bool
	HasBinary(name string) bool
	Interfaces() []string
}

// AddrProbe is optionally implemented by Probes that can inspect assigned interface CIDRs.
type AddrProbe interface {
	InterfaceAddrs(name string) []netip.Prefix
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
func (LiveProbe) InterfaceAddrs(name string) []netip.Prefix {
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		return nil
	}
	addrs, err := ifc.Addrs()
	if err != nil {
		return nil
	}
	var out []netip.Prefix
	for _, a := range addrs {
		if pref, err := netip.ParsePrefix(a.String()); err == nil {
			out = append(out, pref)
		}
	}
	return out
}

// Info captures discovered Docker bridges and subnets that must never be blocked outbound.
type Info struct {
	Detected bool           `json:"detected"`
	Bridges  []string       `json:"bridges,omitempty"`
	Subnets  []netip.Prefix `json:"subnets,omitempty"`
}

func isDockerBridge(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	return n == "docker0" || n == "docker_gwbridge" || reDockerBridge.MatchString(n)
}

// Detect discovers Docker bridges (`docker0`, `docker_gwbridge`, `br-<12hex>`) and subnets
// from assigned bridge interface addresses and `/etc/docker/daemon.json` with zero manual config.
func Detect(p Probe) Info {
	if p == nil {
		p = LiveProbe{}
	}
	var info Info
	hasLinuxSignal := false
	for _, rawIfc := range p.Interfaces() {
		if isDockerBridge(rawIfc) {
			info.Detected = true
			hasLinuxSignal = true
			if !slices.Contains(info.Bridges, rawIfc) {
				info.Bridges = append(info.Bridges, rawIfc)
			}
		}
	}
	hasSock := p.Exists("/var/run/docker.sock")
	hasDaemonJSON := p.Exists("/etc/docker/daemon.json")
	if hasSock || hasDaemonJSON {
		info.Detected = true
		hasLinuxSignal = true
	}
	if p.HasBinary("docker") {
		info.Detected = true
	}
	if !info.Detected {
		return info
	}
	slices.Sort(info.Bridges)

	addSubnetPrefix := func(pref netip.Prefix) {
		cp, err := protocol.CanonicalPrefix(pref)
		if err != nil {
			return
		}
		if !slices.Contains(info.Subnets, cp) {
			info.Subnets = append(info.Subnets, cp)
		}
	}
	addSubnet := func(raw string) {
		pref, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil {
			return
		}
		addSubnetPrefix(pref)
	}

	// Prefer actual CIDRs assigned to detected Docker bridge interfaces.
	hasDocker0Addr := false
	if ap, ok := p.(AddrProbe); ok {
		for _, br := range info.Bridges {
			for _, pref := range ap.InterfaceAddrs(br) {
				if pref.Addr().IsLoopback() || pref.Addr().IsLinkLocalUnicast() {
					continue
				}
				addSubnetPrefix(pref)
				if strings.EqualFold(br, "docker0") && pref.Addr().Is4() {
					hasDocker0Addr = true
				}
			}
		}
	}

	hasExplicitBIP := false
	if raw, ok := p.ReadFile("/etc/docker/daemon.json"); ok {
		hasLinuxSignal = true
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
				hasExplicitBIP = true
				addSubnet(cfg.BIP)
			}
			if cfg.FixedCIDRV6 != "" {
				addSubnet(cfg.FixedCIDRV6)
			}
			for _, pool := range cfg.DefaultAddressPools {
				if pool.Base == "" {
					continue
				}
				pref, err := netip.ParsePrefix(strings.TrimSpace(pool.Base))
				if err != nil {
					continue
				}
				// Refuse overly broad supernets (e.g. 10.0.0.0/8, 172.16.0.0/12) so we never
				// silently disable banning across unrelated LAN/VPN/cloud-neighbor space.
				if (pref.Addr().Is4() && pref.Bits() < 16) || (pref.Addr().Is6() && pref.Bits() < 48) {
					continue
				}
				addSubnetPrefix(pref)
			}
		}
	}

	// Only fall back to default 172.17.0.0/16 on Linux-style Docker hosts when neither
	// daemon.json `bip` nor an actual `docker0` IPv4 address was discovered.
	if hasLinuxSignal && !hasExplicitBIP && !hasDocker0Addr {
		addSubnet("172.17.0.0/16")
	}

	slices.SortFunc(info.Subnets, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	return info
}
