package policy

import (
	"fmt"
	"math"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/openserverfirewall/osfw/pkg/protocol"
)

const CurrentSchema = "nlkfw.config.v1"

// Policy is the structured, human-readable replacement for legacy csf.conf.
type Policy struct {
	Schema         string          `yaml:"schema" json:"schema"`
	Extends        string          `yaml:"extends,omitempty" json:"extends,omitempty"`
	Mode           string          `yaml:"mode" json:"mode"`
	DryRun         bool            `yaml:"dry_run" json:"dry_run"`
	TrustedProxies []string        `yaml:"trusted_proxies,omitempty" json:"trusted_proxies,omitempty"`
	Ports          PortsConfig     `yaml:"ports" json:"ports"`
	Whitelist      WhitelistConfig `yaml:"whitelist" json:"whitelist"`
	Bans           BansConfig      `yaml:"bans" json:"bans"`
	Limits         LimitsConfig    `yaml:"limits" json:"limits"`
	GeoIP          GeoIPConfig     `yaml:"geoip" json:"geoip"`
	Updates        UpdatesConfig   `yaml:"updates" json:"updates"`
	Logging        LoggingConfig   `yaml:"logging" json:"logging"`
	IPC            IPCConfig       `yaml:"ipc" json:"ipc"`
	API            APIConfig       `yaml:"api" json:"api"`
}

// ParsedTrustedProxies parses and canonicalizes configured reverse-proxy/CDN IPs or CIDRs.
func (p *Policy) ParsedTrustedProxies() ([]netip.Prefix, error) {
	if len(p.TrustedProxies) == 0 {
		return nil, nil
	}
	out := make([]netip.Prefix, 0, len(p.TrustedProxies))
	for _, s := range p.TrustedProxies {
		raw := strings.TrimSpace(s)
		pref, err := netip.ParsePrefix(raw)
		if err != nil {
			a, aerr := netip.ParseAddr(raw)
			if aerr != nil {
				return nil, fmt.Errorf("invalid trusted_proxies entry %q", s)
			}
			u := a.Unmap()
			pref = netip.PrefixFrom(u, u.BitLen())
		}
		cp, err := protocol.CanonicalPrefix(pref)
		if err != nil {
			return nil, fmt.Errorf("invalid trusted_proxies entry %q: %w", s, err)
		}
		out = append(out, cp)
	}
	return out, nil
}

type PortsConfig struct {
	Inbound  PortSet `yaml:"inbound" json:"inbound"`
	Outbound PortSet `yaml:"outbound" json:"outbound"`
}

type PortSet struct {
	TCP []int `yaml:"tcp" json:"tcp"`
	UDP []int `yaml:"udp" json:"udp"`
}

type WhitelistConfig struct {
	StaticIPs         []string `yaml:"static_ips,omitempty" json:"static_ips,omitempty"`
	StaticCIDRs       []string `yaml:"static_cidrs,omitempty" json:"static_cidrs,omitempty"`
	IncludeLoopback   bool     `yaml:"include_loopback" json:"include_loopback"`
	IncludePrivate    bool     `yaml:"include_private" json:"include_private"`
	K8sProtectedCIDRs []string `yaml:"k8s_protected_cidrs,omitempty" json:"k8s_protected_cidrs,omitempty"`
}

type BansConfig struct {
	Direction     string `yaml:"direction" json:"direction"`
	DefaultTTL    string `yaml:"default_ttl" json:"default_ttl"`
	SubnetAutoBan bool   `yaml:"subnet_auto_ban" json:"subnet_auto_ban"`
}

type LimitsConfig struct {
	PortFlood []PortFloodRule `yaml:"portflood,omitempty" json:"portflood,omitempty"`
	ConnLimit []ConnLimitRule `yaml:"connlimit,omitempty" json:"connlimit,omitempty"`
	SynFlood  SynFloodConfig  `yaml:"synflood" json:"synflood"`
}

type PortFloodRule struct {
	Port   int    `yaml:"port" json:"port"`
	Proto  string `yaml:"proto" json:"proto"`
	Max    int    `yaml:"max" json:"max"`
	Window string `yaml:"window" json:"window"`
	Action string `yaml:"action" json:"action"`
}

type ConnLimitRule struct {
	Port int `yaml:"port" json:"port"`
	Max  int `yaml:"max" json:"max"`
}

type SynFloodConfig struct {
	Enabled bool `yaml:"enabled" json:"enabled"`
	Rate    int  `yaml:"rate" json:"rate"`
	Burst   int  `yaml:"burst" json:"burst"`
}

type GeoIPConfig struct {
	Enabled        bool     `yaml:"enabled" json:"enabled"`
	DenyCountries  []string `yaml:"deny_countries,omitempty" json:"deny_countries,omitempty"`
	AllowCountries []string `yaml:"allow_countries,omitempty" json:"allow_countries,omitempty"`
}

type UpdatesConfig struct {
	Binary BinaryUpdateConfig `yaml:"binary" json:"binary"`
	Feeds  FeedUpdateConfig   `yaml:"feeds" json:"feeds"`
}

type BinaryUpdateConfig struct {
	Mode                 string `yaml:"mode" json:"mode"`
	SoakPeriod           string `yaml:"soak_period" json:"soak_period"`
	AllowEmergencyBypass bool   `yaml:"allow_emergency_bypass" json:"allow_emergency_bypass"`
	Track                string `yaml:"track" json:"track"`
}

type FeedUpdateConfig struct {
	AutoApply     bool    `yaml:"auto_apply" json:"auto_apply"`
	MaxEntries    int     `yaml:"max_entries" json:"max_entries"`
	MaxDeltaRatio float64 `yaml:"max_delta_ratio" json:"max_delta_ratio"`
	MaxRegexLen   int     `yaml:"max_regex_len" json:"max_regex_len"`
	MaxSignatures int     `yaml:"max_signatures" json:"max_signatures"`
}

type LoggingConfig struct {
	Level     string `yaml:"level" json:"level"`
	AuditPath string `yaml:"audit_path" json:"audit_path"`
}

type IPCConfig struct {
	Enabled    bool   `yaml:"enabled" json:"enabled"`
	SocketPath string `yaml:"socket_path,omitempty" json:"socket_path,omitempty"`
	PipePath   string `yaml:"pipe_path,omitempty" json:"pipe_path,omitempty"`
}

type APIConfig struct {
	Enabled     bool     `yaml:"enabled" json:"enabled"`
	Listen      string   `yaml:"listen" json:"listen"`
	TLSCertFile string   `yaml:"tls_cert_file,omitempty" json:"tls_cert_file,omitempty"`
	TLSKeyFile  string   `yaml:"tls_key_file,omitempty" json:"tls_key_file,omitempty"`
	AllowedIPs  []string `yaml:"allowed_ips,omitempty" json:"allowed_ips,omitempty"`
}

// DefaultPolicy returns the safe baseline configuration before any profile or user override.
func DefaultPolicy() Policy {
	return Policy{
		Schema: CurrentSchema,
		Mode:   "native",
		DryRun: true,
		Whitelist: WhitelistConfig{
			IncludeLoopback: true,
			IncludePrivate:  false,
		},
		Bans: BansConfig{
			Direction:     string(protocol.DirectionBoth),
			DefaultTTL:    "1h",
			SubnetAutoBan: false,
		},
		Updates: UpdatesConfig{
			Binary: BinaryUpdateConfig{
				Mode:                 "notify_and_stage",
				SoakPeriod:           "72h",
				AllowEmergencyBypass: false,
				Track:                "stable",
			},
			Feeds: FeedUpdateConfig{
				AutoApply:     true,
				MaxEntries:    250000,
				MaxDeltaRatio: 0.5,
				MaxRegexLen:   512,
				MaxSignatures: 5000,
			},
		},
		Logging: LoggingConfig{
			Level: "info",
		},
		IPC: IPCConfig{
			Enabled: true,
		},
		API: APIConfig{
			Enabled: false,
			Listen:  "0.0.0.0:9443",
		},
	}
}

var validModes = []string{"native", "block_only", "csf_coexist", "k8s_safe"}
var validUpdateModes = []string{"notify_and_stage", "auto_after_soak"}

func checkPorts(label string, ports []int) error {
	for _, port := range ports {
		if port < 1 || port > 65535 {
			return fmt.Errorf("invalid %s port %d (must be 1..65535)", label, port)
		}
	}
	return nil
}

// Validate checks schema, bounds, modes, CIDRs, durations, and remote API safety invariants.
func (p *Policy) Validate() error {
	if p.Schema != CurrentSchema {
		return fmt.Errorf("unsupported schema %q (expected %q)", p.Schema, CurrentSchema)
	}
	if !slices.Contains(validModes, p.Mode) {
		return fmt.Errorf("invalid mode %q (allowed: %s)", p.Mode, strings.Join(validModes, ", "))
	}
	if !protocol.Direction(p.Bans.Direction).Valid() {
		return fmt.Errorf("invalid bans.direction %q", p.Bans.Direction)
	}
	if p.Bans.DefaultTTL != "" {
		d, err := time.ParseDuration(p.Bans.DefaultTTL)
		if err != nil || d < 0 {
			return fmt.Errorf("invalid bans.default_ttl %q", p.Bans.DefaultTTL)
		}
	}
	if err := checkPorts("ports.inbound.tcp", p.Ports.Inbound.TCP); err != nil {
		return err
	}
	if err := checkPorts("ports.inbound.udp", p.Ports.Inbound.UDP); err != nil {
		return err
	}
	if err := checkPorts("ports.outbound.tcp", p.Ports.Outbound.TCP); err != nil {
		return err
	}
	if err := checkPorts("ports.outbound.udp", p.Ports.Outbound.UDP); err != nil {
		return err
	}
	for _, s := range p.Whitelist.StaticIPs {
		if _, err := netip.ParseAddr(s); err != nil {
			return fmt.Errorf("invalid whitelist.static_ips entry %q: %w", s, err)
		}
	}
	for _, s := range p.Whitelist.StaticCIDRs {
		if _, err := netip.ParsePrefix(s); err != nil {
			return fmt.Errorf("invalid whitelist.static_cidrs entry %q: %w", s, err)
		}
	}
	for _, s := range p.Whitelist.K8sProtectedCIDRs {
		if _, err := netip.ParsePrefix(s); err != nil {
			return fmt.Errorf("invalid whitelist.k8s_protected_cidrs entry %q: %w", s, err)
		}
	}
	if _, err := p.ParsedTrustedProxies(); err != nil {
		return err
	}
	if !slices.Contains(validUpdateModes, p.Updates.Binary.Mode) {
		return fmt.Errorf("invalid updates.binary.mode %q", p.Updates.Binary.Mode)
	}
	if p.Updates.Binary.SoakPeriod != "" {
		d, err := time.ParseDuration(p.Updates.Binary.SoakPeriod)
		if err != nil || d < 0 {
			return fmt.Errorf("invalid updates.binary.soak_period %q", p.Updates.Binary.SoakPeriod)
		}
	}
	if math.IsNaN(p.Updates.Feeds.MaxDeltaRatio) || math.IsInf(p.Updates.Feeds.MaxDeltaRatio, 0) || p.Updates.Feeds.MaxDeltaRatio < 0 {
		return fmt.Errorf("invalid updates.feeds.max_delta_ratio %v", p.Updates.Feeds.MaxDeltaRatio)
	}
	if p.Updates.Feeds.MaxEntries < 0 || p.Updates.Feeds.MaxRegexLen < 0 || p.Updates.Feeds.MaxSignatures < 0 {
		return fmt.Errorf("feed limits cannot be negative")
	}
	for _, pf := range p.Limits.PortFlood {
		if pf.Port < 1 || pf.Port > 65535 || pf.Max <= 0 {
			return fmt.Errorf("invalid limits.portflood rule port=%d max=%d", pf.Port, pf.Max)
		}
		if pf.Proto != "tcp" && pf.Proto != "udp" {
			return fmt.Errorf("invalid limits.portflood proto %q", pf.Proto)
		}
		if pf.Window != "" {
			if d, err := time.ParseDuration(pf.Window); err != nil || d <= 0 {
				return fmt.Errorf("invalid limits.portflood window %q", pf.Window)
			}
		}
	}
	for _, cl := range p.Limits.ConnLimit {
		if cl.Port < 1 || cl.Port > 65535 || cl.Max <= 0 {
			return fmt.Errorf("invalid limits.connlimit rule port=%d max=%d", cl.Port, cl.Max)
		}
	}
	if p.Limits.SynFlood.Enabled && (p.Limits.SynFlood.Rate <= 0 || p.Limits.SynFlood.Burst <= 0) {
		return fmt.Errorf("limits.synflood rate and burst must be positive when enabled")
	}
	if p.API.Enabled {
		if _, _, err := net.SplitHostPort(p.API.Listen); err != nil {
			return fmt.Errorf("invalid api.listen %q: %w", p.API.Listen, err)
		}
		if len(p.API.AllowedIPs) == 0 {
			return fmt.Errorf("api.allowed_ips must be non-empty when api.enabled is true")
		}
		if p.API.TLSCertFile == "" || p.API.TLSKeyFile == "" {
			return fmt.Errorf("api.tls_cert_file and api.tls_key_file are required when api.enabled is true")
		}
		for _, s := range p.API.AllowedIPs {
			if _, err := netip.ParseAddr(s); err != nil {
				if _, perr := netip.ParsePrefix(s); perr != nil {
					return fmt.Errorf("invalid api.allowed_ips entry %q", s)
				}
			}
		}
	}
	return nil
}
