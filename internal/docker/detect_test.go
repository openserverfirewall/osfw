package docker

import (
	"net/netip"
	"slices"
	"testing"
)

type fakeProbe struct {
	files  map[string]string
	ifaces []string
	addrs  map[string][]netip.Prefix
	bins   map[string]bool
}

func (f fakeProbe) ReadFile(p string) (string, bool)       { v, ok := f.files[p]; return v, ok }
func (f fakeProbe) Exists(p string) bool                   { _, ok := f.files[p]; return ok }
func (f fakeProbe) HasBinary(n string) bool                { return f.bins[n] }
func (f fakeProbe) Interfaces() []string                   { return f.ifaces }
func (f fakeProbe) InterfaceAddrs(n string) []netip.Prefix { return f.addrs[n] }

func TestDetectCustomDaemonJSONAndBridges(t *testing.T) {
	info := Detect(fakeProbe{
		files: map[string]string{
			"/etc/docker/daemon.json": `{
				"bip": "10.200.0.1/24",
				"fixed-cidr-v6": "fd00:dead:beef::/64",
				"default-address-pools": [
					{"base": "10.210.0.0/16", "size": 24},
					{"base": "10.0.0.0/8", "size": 24}
				]
			}`,
		},
		ifaces: []string{"eth0", "br-a1b2c3d4e5f6", "docker_gwbridge", "docker0", "br-lan", "veth123456"},
		addrs: map[string][]netip.Prefix{
			"br-a1b2c3d4e5f6": {netip.MustParsePrefix("172.22.0.1/16")},
		},
		bins: map[string]bool{"docker": true},
	})
	if !info.Detected {
		t.Fatalf("expected Docker detected")
	}
	wantBridges := []string{"br-a1b2c3d4e5f6", "docker0", "docker_gwbridge"}
	if !slices.Equal(info.Bridges, wantBridges) {
		t.Fatalf("expected sorted bridges %v, got %v", wantBridges, info.Bridges)
	}
	if slices.Contains(info.Bridges, "br-lan") {
		t.Fatalf("non-Docker br-lan must NOT be included, got %v", info.Bridges)
	}
	for _, want := range []string{"10.200.0.0/24", "10.210.0.0/16", "172.22.0.0/16", "fd00:dead:beef::/64"} {
		wp := netip.MustParsePrefix(want)
		if !slices.Contains(info.Subnets, wp) {
			t.Fatalf("expected Docker subnet %s in %v", wp, info.Subnets)
		}
	}
	// When bip is overridden, 172.17.0.0/16 must NOT be added unconditionally.
	if slices.Contains(info.Subnets, netip.MustParsePrefix("172.17.0.0/16")) {
		t.Fatalf("172.17.0.0/16 must not be added when bip overrides default: %v", info.Subnets)
	}
	// Overly broad supernet pools (e.g. 10.0.0.0/8) must NOT be whitelisted wholesale.
	if slices.Contains(info.Subnets, netip.MustParsePrefix("10.0.0.0/8")) {
		t.Fatalf("broad supernet 10.0.0.0/8 must not be auto-whitelisted: %v", info.Subnets)
	}
}

func TestDetectMissingDaemonJSONDefaults(t *testing.T) {
	info := Detect(fakeProbe{
		ifaces: []string{"eth0", "docker0"},
	})
	if !info.Detected {
		t.Fatalf("expected Docker detected via docker0 interface")
	}
	if !slices.Contains(info.Subnets, netip.MustParsePrefix("172.17.0.0/16")) {
		t.Fatalf("expected default 172.17.0.0/16 subnet, got %v", info.Subnets)
	}
}

func TestDetectBinaryOnlyDoesNotAssumeLinuxSubnets(t *testing.T) {
	info := Detect(fakeProbe{
		ifaces: []string{"Ethernet", "Loopback Pseudo-Interface 1"},
		bins:   map[string]bool{"docker": true},
	})
	if len(info.Subnets) != 0 {
		t.Fatalf("binary-only host without bridges/sock/daemon.json must not assume 172.17.0.0/16, got %+v", info)
	}
}

func TestDetectNoDocker(t *testing.T) {
	info := Detect(fakeProbe{ifaces: []string{"eth0", "lo", "br-lan"}})
	if info.Detected || len(info.Subnets) != 0 {
		t.Fatalf("expected no Docker detected, got %+v", info)
	}
}
