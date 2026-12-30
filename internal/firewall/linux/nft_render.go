package linuxfw

import (
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/nlksoft/nlkfw/internal/policy"
	"github.com/nlksoft/nlkfw/pkg/protocol"
)

var reSafeSetName = regexp.MustCompile(`^[a-z0-9_]+$`)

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
	cp := make([]int, len(ports))
	copy(cp, ports)
	sort.Ints(cp)
	parts := make([]string, len(cp))
	for i, p := range cp {
		parts[i] = strconv.Itoa(p)
	}
	return strings.Join(parts, ", ")
}

func splitPrefixes(list []netip.Prefix) (v4, v6 []string) {
	for _, p := range list {
		cp, err := protocol.CanonicalPrefix(p)
		if err != nil {
			continue
		}
		if cp.Addr().Is4() {
			v4 = append(v4, formatElem(cp))
		} else {
			v6 = append(v6, formatElem(cp))
		}
	}
	return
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
	var b strings.Builder
	b.WriteString("add table inet nlkfw\n")
	b.WriteString("delete table inet nlkfw\n")
	b.WriteString("table inet nlkfw {\n")

	wlV4, wlV6 := splitPrefixes(wl)
	writeSet := func(name, typ string, flags []string, elems []string) {
		fmt.Fprintf(&b, "    set %s {\n        type %s\n", name, typ)
		if len(flags) > 0 {
			fmt.Fprintf(&b, "        flags %s\n", strings.Join(flags, ", "))
		}
		if len(elems) > 0 {
			fmt.Fprintf(&b, "        elements = { %s }\n", strings.Join(elems, ", "))
		}
		b.WriteString("    }\n")
	}

	writeSet("whitelist_v4", "ipv4_addr", []string{"interval"}, wlV4)
	writeSet("whitelist_v6", "ipv6_addr", []string{"interval"}, wlV6)

	var bothV4, bothV6, inV4, inV6 []string
	for _, br := range activeBans {
		n, err := br.Normalize()
		if err != nil {
			return "", err
		}
		elem := formatBanElem(n)
		if n.Target.Addr().Is4() {
			if n.Direction == protocol.DirectionBoth {
				bothV4 = append(bothV4, elem)
			} else {
				inV4 = append(inV4, elem)
			}
		} else {
			if n.Direction == protocol.DirectionBoth {
				bothV6 = append(bothV6, elem)
			} else {
				inV6 = append(inV6, elem)
			}
		}
	}
	writeSet("block_both_v4", "ipv4_addr", []string{"interval", "timeout"}, bothV4)
	writeSet("block_both_v6", "ipv6_addr", []string{"interval", "timeout"}, bothV6)
	writeSet("block_in_v4", "ipv4_addr", []string{"interval", "timeout"}, inV4)
	writeSet("block_in_v6", "ipv6_addr", []string{"interval", "timeout"}, inV6)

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
		writeSet("feed_"+safe+"_v4", "ipv4_addr", []string{"interval"}, fv4)
		writeSet("feed_"+safe+"_v6", "ipv6_addr", []string{"interval"}, fv6)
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
		b.WriteString(`        iifname { "lo", "cni0", "flannel.*", "cali*", "cilium_*", "kube-ipvs0" } accept` + "\n")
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
	b.WriteString("        ip6 nexthdr ipv6-icmp accept\n")
	b.WriteString("        udp dport 68 accept\n")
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

	if p.Limits.SynFlood.Enabled {
		fmt.Fprintf(&b, "        tcp flags syn limit rate %d/second burst %d packets accept\n", p.Limits.SynFlood.Rate, p.Limits.SynFlood.Burst)
		b.WriteString("        tcp flags syn drop\n")
	}
	for _, pf := range p.Limits.PortFlood {
		win := pf.Window
		if win == "" {
			win = "5s"
		}
		fmt.Fprintf(&b, "        %s dport %d ct state new meter pf_%s_%d { ip saddr limit rate over %d/%s } drop\n", pf.Proto, pf.Port, pf.Proto, pf.Port, pf.Max, win)
	}
	for _, cl := range p.Limits.ConnLimit {
		fmt.Fprintf(&b, "        tcp dport %d ct count over %d drop\n", cl.Port, cl.Max)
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
		b.WriteString("        ip6 nexthdr ipv6-icmp accept\n")
		if len(p.Ports.Outbound.TCP) > 0 {
			fmt.Fprintf(&b, "        tcp dport { %s } accept\n", formatPortList(p.Ports.Outbound.TCP))
		}
		if len(p.Ports.Outbound.UDP) > 0 {
			fmt.Fprintf(&b, "        udp dport { %s } accept\n", formatPortList(p.Ports.Outbound.UDP))
		}
	}
	b.WriteString("    }\n")
	b.WriteString("}\n")
	return b.String(), nil
}

// RenderNftBatch builds incremental atomic set updates for dynamic bans/unbans.
func RenderNftBatch(add []protocol.BanRequest, remove []netip.Prefix) (string, error) {
	var b strings.Builder
	for _, br := range add {
		n, err := br.Normalize()
		if err != nil {
			return "", err
		}
		setName := "block_both_v4"
		if n.Target.Addr().Is4() {
			if n.Direction == protocol.DirectionInbound {
				setName = "block_in_v4"
			}
		} else {
			if n.Direction == protocol.DirectionBoth {
				setName = "block_both_v6"
			} else {
				setName = "block_in_v6"
			}
		}
		fmt.Fprintf(&b, "add element inet nlkfw %s { %s }\n", setName, formatBanElem(n))
	}
	for _, p := range remove {
		cp, err := protocol.CanonicalPrefix(p)
		if err != nil {
			return "", err
		}
		elem := formatElem(cp)
		if cp.Addr().Is4() {
			fmt.Fprintf(&b, "delete element inet nlkfw block_both_v4 { %s }\n", elem)
			fmt.Fprintf(&b, "delete element inet nlkfw block_in_v4 { %s }\n", elem)
		} else {
			fmt.Fprintf(&b, "delete element inet nlkfw block_both_v6 { %s }\n", elem)
			fmt.Fprintf(&b, "delete element inet nlkfw block_in_v6 { %s }\n", elem)
		}
	}
	return b.String(), nil
}

// RenderNftFeedSwap atomically replaces a metadata-free feed set inside inet nlkfw.
func RenderNftFeedSwap(feedName string, cidrs []netip.Prefix) (string, error) {
	safe := sanitizeFeedName(feedName)
	v4, v6 := splitPrefixes(cidrs)
	var b strings.Builder
	fmt.Fprintf(&b, "flush set inet nlkfw feed_%s_v4\n", safe)
	if len(v4) > 0 {
		fmt.Fprintf(&b, "add element inet nlkfw feed_%s_v4 { %s }\n", safe, strings.Join(v4, ", "))
	}
	fmt.Fprintf(&b, "flush set inet nlkfw feed_%s_v6\n", safe)
	if len(v6) > 0 {
		fmt.Fprintf(&b, "add element inet nlkfw feed_%s_v6 { %s }\n", safe, strings.Join(v6, ", "))
	}
	return b.String(), nil
}
