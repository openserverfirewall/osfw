package linuxfw

import (
	"bytes"
	"fmt"
	"math"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/openserverfirewall/osfw/internal/docker"
	"github.com/openserverfirewall/osfw/internal/policy"
	"github.com/openserverfirewall/osfw/pkg/protocol"
)

var reSafeSetName = regexp.MustCompile(`^[a-z0-9_]+$`)

// BanRemoval identifies a prefix and the exact direction set it belongs to.
type BanRemoval struct {
	Prefix    netip.Prefix
	Direction protocol.Direction
}

func sanitizeFeedName(name string) string {
	s := strings.ToLower(strings.TrimSpace(name))
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	res := strings.Trim(b.String(), "_")
	if res == "" {
		res = "default"
	}
	return res
}

func formatElem(p netip.Prefix) string {
	if p.Addr().Is4() && p.Bits() == 32 {
		return p.Addr().String()
	}
	if p.Addr().Is6() && p.Bits() == 128 {
		return p.Addr().String()
	}
	return p.String()
}

func formatBanElem(r protocol.BanRequest) string {
	base := formatElem(r.Target)
	if r.Duration > 0 {
		secs := int64(r.Duration / time.Second)
		if secs < 1 {
			secs = 1
		}
		return fmt.Sprintf("%s timeout %ds", base, secs)
	}
	return base
}

func formatPortList(ports []int) string {
	seen := make(map[int]bool, len(ports))
	cp := make([]int, 0, len(ports))
	for _, p := range ports {
		if !seen[p] {
			seen[p] = true
			cp = append(cp, p)
		}
	}
	sort.Ints(cp)
	parts := make([]string, len(cp))
	for i, p := range cp {
		parts[i] = strconv.Itoa(p)
	}
	return strings.Join(parts, ", ")
}

// coalescePrefixes deduplicates and removes overlapping sub-prefixes so nftables
// `flags interval` sets never fail with "interval overlaps with an existing one".
func coalescePrefixes(list []netip.Prefix) []netip.Prefix {
	if len(list) == 0 {
		return nil
	}
	cp := make([]netip.Prefix, 0, len(list))
	for _, p := range list {
		mp, err := protocol.CanonicalPrefix(p)
		if err != nil {
			continue
		}
		cp = append(cp, mp)
	}
	sort.Slice(cp, func(i, j int) bool {
		if cp[i].Addr().Is4() != cp[j].Addr().Is4() {
			return cp[i].Addr().Is4()
		}
		if c := bytes.Compare(cp[i].Addr().AsSlice(), cp[j].Addr().AsSlice()); c != 0 {
			return c < 0
		}
		return cp[i].Bits() < cp[j].Bits() // broader prefix first
	})
	var out []netip.Prefix
	for _, p := range cp {
		if len(out) > 0 && out[len(out)-1].Addr().Is4() == p.Addr().Is4() && out[len(out)-1].Overlaps(p) {
			continue
		}
		out = append(out, p)
	}
	return out
}

func splitPrefixes(list []netip.Prefix) (v4, v6 []string) {
	for _, cp := range coalescePrefixes(list) {
		if cp.Addr().Is4() {
			v4 = append(v4, formatElem(cp))
		} else {
			v6 = append(v6, formatElem(cp))
		}
	}
	return
}

func splitBanPrefixes(list []protocol.BanRequest) (bothV4, bothV6, inV4, inV6 []string, err error) {
	seenBoth := make(map[netip.Prefix]bool)
	seenIn := make(map[netip.Prefix]bool)
	for _, br := range list {
		n, nerr := br.Normalize()
		if nerr != nil {
			return nil, nil, nil, nil, nerr
		}
		elem := formatBanElem(n)
		if n.Direction == protocol.DirectionBoth {
			if seenBoth[n.Target] {
				continue
			}
			seenBoth[n.Target] = true
			if n.Target.Addr().Is4() {
				bothV4 = append(bothV4, elem)
			} else {
				bothV6 = append(bothV6, elem)
			}
		} else {
			if seenIn[n.Target] {
				continue
			}
			seenIn[n.Target] = true
			if n.Target.Addr().Is4() {
				inV4 = append(inV4, elem)
			} else {
				inV6 = append(inV6, elem)
			}
		}
	}
	return
}

func scaleRatePerUnit(max int, windowStr string) (rate int, unit string, timeout string) {
	d := 5 * time.Second
	if windowStr != "" {
		if parsed, err := time.ParseDuration(windowStr); err == nil && parsed > 0 {
			d = parsed
		}
	}
	secs := d.Seconds()
	if secs <= 60 {
		r := int(math.Ceil(float64(max) / secs))
		if r < 1 {
			r = 1
		}
		return r, "second", fmt.Sprintf("%ds", int(math.Ceil(secs)))
	}
	mins := secs / 60.0
	r := int(math.Ceil(float64(max) / mins))
	if r < 1 {
		r = 1
	}
	return r, "minute", fmt.Sprintf("%dm", int(math.Ceil(mins)))
}

// RenderNftRuleset compiles policy, whitelist, active bans, and metadata-free feed sets
// into an atomic nftables script strictly scoped to `table inet nlkfw`.
// NEVER emits `flush ruleset`.
func RenderNftRuleset(
	p policy.Policy,
	wl []netip.Prefix,
	activeBans []protocol.BanRequest,
	feeds map[string][]netip.Prefix,
	filterPrerouting bool,
) (string, error) {
	return RenderNftRulesetWithDocker(p, wl, activeBans, feeds, filterPrerouting, docker.Info{})
}

// RenderNftRulesetWithDocker extends RenderNftRuleset with zero-config Docker awareness:
// emits Docker subnets into dedicated @docker_subnets_v4/@docker_subnets_v6 sets accepted ONLY
// on detected Docker bridge interfaces (preventing external source-IP spoofing bypass), preserves
// container outbound/DNS/inter-bridge traffic, and drops banned & feed IPs entering published ports.
func RenderNftRulesetWithDocker(
	p policy.Policy,
	wl []netip.Prefix,
	activeBans []protocol.BanRequest,
	feeds map[string][]netip.Prefix,
	filterPrerouting bool,
	dCtx docker.Info,
) (string, error) {
	var b strings.Builder
	b.WriteString("add table inet nlkfw\n")
	b.WriteString("delete table inet nlkfw\n")
	b.WriteString("table inet nlkfw {\n")

	wlV4, wlV6 := splitPrefixes(wl)
	var dockerBridges []string
	var dockerV4, dockerV6 []string
	if dCtx.Detected {
		dockerBridges = append([]string(nil), dCtx.Bridges...)
		sort.Strings(dockerBridges)
		dockerV4, dockerV6 = splitPrefixes(dCtx.Subnets)
	}
	writeSet := func(name, typ string, flags []string, timeout string, elems []string) {
		fmt.Fprintf(&b, "    set %s {\n        type %s\n", name, typ)
		if len(flags) > 0 {
			fmt.Fprintf(&b, "        flags %s\n", strings.Join(flags, ", "))
		}
		if timeout != "" {
			fmt.Fprintf(&b, "        timeout %s\n", timeout)
		}
		if len(elems) > 0 {
			fmt.Fprintf(&b, "        elements = { %s }\n", strings.Join(elems, ", "))
		}
		b.WriteString("    }\n")
	}

	writeSet("whitelist_v4", "ipv4_addr", []string{"interval"}, "", wlV4)
	writeSet("whitelist_v6", "ipv6_addr", []string{"interval"}, "", wlV6)
	if dCtx.Detected && (len(dockerV4) > 0 || len(dockerV6) > 0) {
		writeSet("docker_subnets_v4", "ipv4_addr", []string{"interval"}, "", dockerV4)
		writeSet("docker_subnets_v6", "ipv6_addr", []string{"interval"}, "", dockerV6)
	}

	writeDockerScopedAccepts := func() {
		if !dCtx.Detected || len(dockerBridges) == 0 {
			return
		}
		for _, br := range dockerBridges {
			if len(dockerV4) > 0 {
				fmt.Fprintf(&b, "        iifname %q ip saddr @docker_subnets_v4 accept\n", br)
			}
			if len(dockerV6) > 0 {
				fmt.Fprintf(&b, "        iifname %q ip6 saddr @docker_subnets_v6 accept\n", br)
			}
		}
	}

	bothV4, bothV6, inV4, inV6, err := splitBanPrefixes(activeBans)
	if err != nil {
		return "", err
	}
	writeSet("block_both_v4", "ipv4_addr", []string{"interval", "timeout"}, "", bothV4)
	writeSet("block_both_v6", "ipv6_addr", []string{"interval", "timeout"}, "", bothV6)
	writeSet("block_in_v4", "ipv4_addr", []string{"interval", "timeout"}, "", inV4)
	writeSet("block_in_v6", "ipv6_addr", []string{"interval", "timeout"}, "", inV6)

	feedNames := make([]string, 0, len(feeds))
	for k := range feeds {
		feedNames = append(feedNames, k)
	}
	sort.Strings(feedNames)
	for _, fn := range feedNames {
		safe := sanitizeFeedName(fn)
		if !reSafeSetName.MatchString(safe) {
			return "", fmt.Errorf("unsafe feed name %q", fn)
		}
		fv4, fv6 := splitPrefixes(feeds[fn])
		writeSet("feed_"+safe+"_v4", "ipv4_addr", []string{"interval"}, "", fv4)
		writeSet("feed_"+safe+"_v6", "ipv6_addr", []string{"interval"}, "", fv6)
	}

	// Dynamic sets for IPv4 & IPv6 portflood and per-IP connlimit (no deprecated `meter`).
	for i, pf := range p.Limits.PortFlood {
		_, _, win := scaleRatePerUnit(pf.Max, pf.Window)
		writeSet(fmt.Sprintf("pf_v4_%d", i), "ipv4_addr", []string{"dynamic", "timeout"}, win, nil)
		writeSet(fmt.Sprintf("pf_v6_%d", i), "ipv6_addr", []string{"dynamic", "timeout"}, win, nil)
	}
	for i := range p.Limits.ConnLimit {
		writeSet(fmt.Sprintf("cl_v4_%d", i), "ipv4_addr", []string{"dynamic"}, "", nil)
		writeSet(fmt.Sprintf("cl_v6_%d", i), "ipv6_addr", []string{"dynamic"}, "", nil)
	}

	inputPolicy := "accept"
	outputPolicy := "accept"
	if p.Mode == "native" {
		inputPolicy = "drop"
		outputPolicy = "drop"
	}

	if p.Mode == "k8s_safe" && filterPrerouting {
		b.WriteString("    chain prerouting {\n")
		b.WriteString("        type filter hook prerouting priority -150; policy accept;\n")
		// Emit individual wildcard rules (anonymous ifname sets do not support wildcards).
		for _, ifc := range []string{"lo", "cni0", "flannel.*", "cali*", "cilium_*", "kube-ipvs0"} {
			fmt.Fprintf(&b, "        iifname %q accept\n", ifc)
		}
		writeDockerScopedAccepts()
		b.WriteString("        ip saddr @whitelist_v4 accept\n")
		b.WriteString("        ip6 saddr @whitelist_v6 accept\n")
		b.WriteString("        ip saddr @block_both_v4 drop\n")
		b.WriteString("        ip6 saddr @block_both_v6 drop\n")
		b.WriteString("        ip saddr @block_in_v4 drop\n")
		b.WriteString("        ip6 saddr @block_in_v6 drop\n")
		b.WriteString("    }\n")
	}

	// INPUT chain (safety accepts ALWAYS precede any drop).
	fmt.Fprintf(&b, "    chain input {\n        type filter hook input priority 0; policy %s;\n", inputPolicy)
	b.WriteString(`        iifname "lo" accept` + "\n")
	b.WriteString("        ct state established,related accept\n")
	b.WriteString("        ip protocol icmp accept\n")
	b.WriteString("        meta l4proto ipv6-icmp accept\n")
	b.WriteString("        udp sport 67 udp dport 68 accept\n")
	b.WriteString("        udp sport 547 udp dport 546 accept\n")
	writeDockerScopedAccepts()
	b.WriteString("        ip saddr @whitelist_v4 accept\n")
	b.WriteString("        ip6 saddr @whitelist_v6 accept\n")

	b.WriteString("        ip saddr @block_both_v4 drop\n")
	b.WriteString("        ip6 saddr @block_both_v6 drop\n")
	b.WriteString("        ip saddr @block_in_v4 drop\n")
	b.WriteString("        ip6 saddr @block_in_v6 drop\n")
	for _, fn := range feedNames {
		safe := sanitizeFeedName(fn)
		fmt.Fprintf(&b, "        ip saddr @feed_%s_v4 drop\n", safe)
		fmt.Fprintf(&b, "        ip6 saddr @feed_%s_v6 drop\n", safe)
	}

	// Pure-SYN flood drop-over (never accepts closed ports!).
	if p.Limits.SynFlood.Enabled {
		fmt.Fprintf(&b, "        tcp flags & (fin|syn|rst|ack) == syn limit rate over %d/second burst %d packets drop\n", p.Limits.SynFlood.Rate, p.Limits.SynFlood.Burst)
	}
	for i, pf := range p.Limits.PortFlood {
		proto := pf.Proto
		if proto != "udp" {
			proto = "tcp"
		}
		rate, unit, _ := scaleRatePerUnit(pf.Max, pf.Window)
		fmt.Fprintf(&b, "        %s dport %d ct state new add @pf_v4_%d { ip saddr limit rate over %d/%s burst %d packets } drop\n", proto, pf.Port, i, rate, unit, pf.Max)
		fmt.Fprintf(&b, "        %s dport %d ct state new add @pf_v6_%d { ip6 saddr limit rate over %d/%s burst %d packets } drop\n", proto, pf.Port, i, rate, unit, pf.Max)
	}
	for i, cl := range p.Limits.ConnLimit {
		fmt.Fprintf(&b, "        tcp dport %d add @cl_v4_%d { ip saddr ct count over %d } drop\n", cl.Port, i, cl.Max)
		fmt.Fprintf(&b, "        tcp dport %d add @cl_v6_%d { ip6 saddr ct count over %d } drop\n", cl.Port, i, cl.Max)
	}
	if p.Mode == "native" {
		if len(p.Ports.Inbound.TCP) > 0 {
			fmt.Fprintf(&b, "        tcp dport { %s } accept\n", formatPortList(p.Ports.Inbound.TCP))
		}
		if len(p.Ports.Inbound.UDP) > 0 {
			fmt.Fprintf(&b, "        udp dport { %s } accept\n", formatPortList(p.Ports.Inbound.UDP))
		}
	}
	b.WriteString("    }\n")

	// OUTPUT chain (outbound protection for DirectionBoth bans & native outbound allowlist).
	fmt.Fprintf(&b, "    chain output {\n        type filter hook output priority 0; policy %s;\n", outputPolicy)
	b.WriteString(`        oifname "lo" accept` + "\n")
	b.WriteString("        ct state established,related accept\n")
	if dCtx.Detected && len(dockerBridges) > 0 {
		for _, br := range dockerBridges {
			if len(dockerV4) > 0 {
				fmt.Fprintf(&b, "        oifname %q ip daddr @docker_subnets_v4 accept\n", br)
			}
			if len(dockerV6) > 0 {
				fmt.Fprintf(&b, "        oifname %q ip6 daddr @docker_subnets_v6 accept\n", br)
			}
		}
	}
	b.WriteString("        ip daddr @whitelist_v4 accept\n")
	b.WriteString("        ip6 daddr @whitelist_v6 accept\n")
	b.WriteString("        ip daddr @block_both_v4 drop\n")
	b.WriteString("        ip6 daddr @block_both_v6 drop\n")
	for _, fn := range feedNames {
		safe := sanitizeFeedName(fn)
		fmt.Fprintf(&b, "        ip daddr @feed_%s_v4 drop\n", safe)
		fmt.Fprintf(&b, "        ip6 daddr @feed_%s_v6 drop\n", safe)
	}
	if p.Mode == "native" {
		b.WriteString("        ip protocol icmp accept\n")
		b.WriteString("        meta l4proto ipv6-icmp accept\n")
		b.WriteString("        udp dport { 67, 547 } accept\n")
		if len(p.Ports.Outbound.TCP) > 0 {
			fmt.Fprintf(&b, "        tcp dport { %s } accept\n", formatPortList(p.Ports.Outbound.TCP))
		}
		if len(p.Ports.Outbound.UDP) > 0 {
			fmt.Fprintf(&b, "        udp dport { %s } accept\n", formatPortList(p.Ports.Outbound.UDP))
		}
	}
	b.WriteString("    }\n")

	// Zero-config Docker forward chain: preserves container outbound, DNS, and inter-bridge traffic
	// via `iifname` + conntrack, while dropping banned and threat-feed external IPs targeting published
	// container ports (NO `oifname` accept, NEVER touches DOCKER-USER).
	if dCtx.Detected {
		b.WriteString("    chain forward {\n")
		b.WriteString("        type filter hook forward priority -5; policy accept;\n")
		b.WriteString("        ct state established,related accept\n")
		for _, br := range dockerBridges {
			fmt.Fprintf(&b, "        iifname %q accept\n", br)
		}
		b.WriteString("        ip saddr @whitelist_v4 accept\n")
		b.WriteString("        ip6 saddr @whitelist_v6 accept\n")
		b.WriteString("        ip saddr @block_both_v4 drop\n")
		b.WriteString("        ip6 saddr @block_both_v6 drop\n")
		b.WriteString("        ip saddr @block_in_v4 drop\n")
		b.WriteString("        ip6 saddr @block_in_v6 drop\n")
		for _, fn := range feedNames {
			safe := sanitizeFeedName(fn)
			fmt.Fprintf(&b, "        ip saddr @feed_%s_v4 drop\n", safe)
			fmt.Fprintf(&b, "        ip6 saddr @feed_%s_v6 drop\n", safe)
		}
		b.WriteString("    }\n")
	}
	b.WriteString("}\n")
	return b.String(), nil
}

// RenderNftBatch builds incremental atomic set updates assuming DirectionBoth for unknown removals.
func RenderNftBatch(add []protocol.BanRequest, remove []netip.Prefix) (string, error) {
	rems := make([]BanRemoval, 0, len(remove))
	for _, p := range remove {
		rems = append(rems, BanRemoval{Prefix: p, Direction: protocol.DirectionBoth})
	}
	return RenderNftBatchTargeted(add, rems)
}

// RenderNftBatchTargeted deletes each prefix ONLY from its known target set (avoids ENOENT on nft < 1.0.7).
func RenderNftBatchTargeted(add []protocol.BanRequest, remove []BanRemoval) (string, error) {
	var b strings.Builder
	for _, br := range add {
		n, err := br.Normalize()
		if err != nil {
			return "", err
		}
		setName := banSetName(n.Target, n.Direction)
		fmt.Fprintf(&b, "add element inet nlkfw %s { %s }\n", setName, formatBanElem(n))
	}
	for _, rem := range remove {
		cp, err := protocol.CanonicalPrefix(rem.Prefix)
		if err != nil {
			return "", err
		}
		dir := rem.Direction
		if !dir.Valid() {
			dir = protocol.DirectionBoth
		}
		setName := banSetName(cp, dir)
		fmt.Fprintf(&b, "delete element inet nlkfw %s { %s }\n", setName, formatElem(cp))
	}
	return b.String(), nil
}

func banSetName(p netip.Prefix, dir protocol.Direction) string {
	if p.Addr().Is4() {
		if dir == protocol.DirectionInbound {
			return "block_in_v4"
		}
		return "block_both_v4"
	}
	if dir == protocol.DirectionInbound {
		return "block_in_v6"
	}
	return "block_both_v6"
}

// RenderNftFeedSwap atomically ensures and replaces a metadata-free feed set inside inet nlkfw.
func RenderNftFeedSwap(feedName string, cidrs []netip.Prefix) (string, error) {
	safe := sanitizeFeedName(feedName)
	v4, v6 := splitPrefixes(cidrs)
	var b strings.Builder
	fmt.Fprintf(&b, "add set inet nlkfw feed_%s_v4 { type ipv4_addr; flags interval; }\n", safe)
	fmt.Fprintf(&b, "flush set inet nlkfw feed_%s_v4\n", safe)
	if len(v4) > 0 {
		fmt.Fprintf(&b, "add element inet nlkfw feed_%s_v4 { %s }\n", safe, strings.Join(v4, ", "))
	}
	fmt.Fprintf(&b, "add set inet nlkfw feed_%s_v6 { type ipv6_addr; flags interval; }\n", safe)
	fmt.Fprintf(&b, "flush set inet nlkfw feed_%s_v6\n", safe)
	if len(v6) > 0 {
		fmt.Fprintf(&b, "add element inet nlkfw feed_%s_v6 { %s }\n", safe, strings.Join(v6, ", "))
	}
	return b.String(), nil
}
