package policy

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"slices"
	"sort"

	"gopkg.in/yaml.v3"

	"github.com/openserverfirewall/osfw/configs"
)

// FieldSource traces the effective origin of a configuration key.
type FieldSource struct {
	Path   string `json:"path"`
	Value  string `json:"value"`
	Origin string `json:"origin"`
}

// EffectivePolicy pairs the resolved Policy with per-field provenance.
type EffectivePolicy struct {
	Policy  Policy
	Sources map[string]FieldSource
}

// Explain returns field provenance sorted deterministically by path.
func (e *EffectivePolicy) Explain() []FieldSource {
	out := make([]FieldSource, 0, len(e.Sources))
	for _, v := range e.Sources {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

// Load reads and resolves a YAML policy file from disk.
func Load(path string) (*EffectivePolicy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read policy file %q: %w", path, err)
	}
	return LoadBytes(data, path)
}

func decodeStrictYAML(data []byte, dst any) error {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(dst); err != nil && err != io.EOF {
		return err
	}
	return nil
}

// LoadBytes parses YAML policy bytes, applies optional profile inheritance, and validates the result.
func LoadBytes(data []byte, origin string) (*EffectivePolicy, error) {
	base := DefaultPolicy()
	sources := make(map[string]FieldSource)
	record := func(path string, val any, src string) {
		sources[path] = FieldSource{Path: path, Value: fmt.Sprint(val), Origin: src}
	}
	record("schema", base.Schema, "default")
	record("mode", base.Mode, "default")
	record("dry_run", base.DryRun, "default")
	record("bans.direction", base.Bans.Direction, "default")
	record("bans.default_ttl", base.Bans.DefaultTTL, "default")
	record("bans.subnet_auto_ban", base.Bans.SubnetAutoBan, "default")
	record("updates.binary.mode", base.Updates.Binary.Mode, "default")
	record("updates.binary.soak_period", base.Updates.Binary.SoakPeriod, "default")
	record("updates.binary.allow_emergency_bypass", base.Updates.Binary.AllowEmergencyBypass, "default")
	record("api.enabled", base.API.Enabled, "default")

	var rawUser map[string]any
	if err := yaml.Unmarshal(data, &rawUser); err != nil {
		return nil, fmt.Errorf("parse YAML %q: %w", origin, err)
	}

	if ext, ok := rawUser["extends"].(string); ok && ext != "" {
		profData, err := configs.Profiles.ReadFile("profiles/" + ext + ".yaml")
		if err != nil {
			return nil, fmt.Errorf("unknown profile %q", ext)
		}
		var rawProf map[string]any
		if err := yaml.Unmarshal(profData, &rawProf); err != nil {
			return nil, fmt.Errorf("parse built-in profile %q: %w", ext, err)
		}
		if err := decodeStrictYAML(profData, &base); err != nil {
			return nil, fmt.Errorf("decode built-in profile %q: %w", ext, err)
		}
		recordMap(sources, "", rawProf, "profile:"+ext)
	}

	if err := decodeStrictYAML(data, &base); err != nil {
		return nil, fmt.Errorf("decode YAML %q: %w", origin, err)
	}
	recordMap(sources, "", rawUser, "file:"+origin)

	if err := base.Validate(); err != nil {
		return nil, fmt.Errorf("validate policy %q: %w", origin, err)
	}
	return &EffectivePolicy{Policy: base, Sources: sources}, nil
}

func recordMap(dst map[string]FieldSource, prefix string, m map[string]any, origin string) {
	for k, v := range m {
		full := k
		if prefix != "" {
			full = prefix + "." + k
		}
		if sub, ok := v.(map[string]any); ok {
			recordMap(dst, full, sub, origin)
			continue
		}
		dst[full] = FieldSource{Path: full, Value: fmt.Sprint(v), Origin: origin}
	}
}

func diffPorts(label string, prev, next []int) []string {
	var out []string
	for _, p := range next {
		if !slices.Contains(prev, p) {
			out = append(out, fmt.Sprintf("+ %s %d", label, p))
		}
	}
	for _, p := range prev {
		if !slices.Contains(next, p) {
			out = append(out, fmt.Sprintf("- %s %d", label, p))
		}
	}
	return out
}

// Diff produces a human-readable summary of effective changes between prev and next.
func Diff(prev, next *Policy) []string {
	var out []string
	if prev.Mode != next.Mode {
		out = append(out, fmt.Sprintf("~ mode: %s -> %s", prev.Mode, next.Mode))
	}
	if prev.DryRun != next.DryRun {
		out = append(out, fmt.Sprintf("~ dry_run: %v -> %v", prev.DryRun, next.DryRun))
	}
	if prev.Bans.Direction != next.Bans.Direction {
		out = append(out, fmt.Sprintf("~ bans.direction: %s -> %s", prev.Bans.Direction, next.Bans.Direction))
	}
	out = append(out, diffPorts("ports.inbound.tcp", prev.Ports.Inbound.TCP, next.Ports.Inbound.TCP)...)
	out = append(out, diffPorts("ports.inbound.udp", prev.Ports.Inbound.UDP, next.Ports.Inbound.UDP)...)
	out = append(out, diffPorts("ports.outbound.tcp", prev.Ports.Outbound.TCP, next.Ports.Outbound.TCP)...)
	out = append(out, diffPorts("ports.outbound.udp", prev.Ports.Outbound.UDP, next.Ports.Outbound.UDP)...)
	for _, tp := range next.TrustedProxies {
		if !slices.Contains(prev.TrustedProxies, tp) {
			out = append(out, fmt.Sprintf("+ trusted_proxies %s", tp))
		}
	}
	for _, tp := range prev.TrustedProxies {
		if !slices.Contains(next.TrustedProxies, tp) {
			out = append(out, fmt.Sprintf("- trusted_proxies %s", tp))
		}
	}
	if prev.GeoIP.Enabled != next.GeoIP.Enabled {
		out = append(out, fmt.Sprintf("~ geoip.enabled: %v -> %v", prev.GeoIP.Enabled, next.GeoIP.Enabled))
	}
	if prev.Limits.SynFlood.Enabled != next.Limits.SynFlood.Enabled {
		out = append(out, fmt.Sprintf("~ limits.synflood.enabled: %v -> %v", prev.Limits.SynFlood.Enabled, next.Limits.SynFlood.Enabled))
	}
	return out
}
