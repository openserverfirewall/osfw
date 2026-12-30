package whitelist

import (
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"

	"github.com/openserverfirewall/osfw/pkg/protocol"
)

var (
	loopbackV4  = netip.MustParsePrefix("127.0.0.0/8")
	loopbackV6  = netip.MustParsePrefix("::1/128")
	mappedV4All = netip.MustParsePrefix("::ffff:0:0/96")

	privateRanges = []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("fc00::/7"),
		netip.MustParsePrefix("fe80::/10"),
	}
)

// Config defines static protected addresses and guard options.
type Config struct {
	StaticIPs         []string
	StaticCIDRs       []string
	IncludeLoopback   bool
	IncludePrivate    bool
	K8sProtectedCIDRs []string
}

type rule struct {
	prefix netip.Prefix
	origin string
}

type snapshot struct {
	v4 []rule
	v6 []rule
}

// Guard enforces zero-tolerance allowlist invariants across IPv4, IPv6, and IPv4-mapped IPv6.
type Guard struct {
	mu             sync.Mutex
	staticRules    []rule
	dynamicSources map[string][]rule
	failedInit     map[string]bool
	failedRefresh  map[string]bool
	activeSessions []netip.Prefix
	snap           atomic.Pointer[snapshot]
}

// New constructs a Guard with static invariants validated up front.
func New(cfg Config) (*Guard, error) {
	g := &Guard{
		dynamicSources: make(map[string][]rule),
		failedInit:     make(map[string]bool),
		failedRefresh:  make(map[string]bool),
	}

	if cfg.IncludeLoopback {
		g.staticRules = append(g.staticRules,
			rule{prefix: loopbackV4, origin: "builtin:loopback"},
			rule{prefix: loopbackV6, origin: "builtin:loopback"},
		)
	}
	if cfg.IncludePrivate {
		for _, p := range privateRanges {
			g.staticRules = append(g.staticRules, rule{prefix: p, origin: "builtin:private"})
		}
	}

	for _, s := range cfg.StaticIPs {
		addr, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("invalid static IP %q: %w", s, err)
		}
		addr = addr.Unmap()
		p := netip.PrefixFrom(addr, addr.BitLen())
		g.staticRules = append(g.staticRules, rule{prefix: p, origin: "static:ip"})
	}
	for _, s := range cfg.StaticCIDRs {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, fmt.Errorf("invalid static CIDR %q: %w", s, err)
		}
		cp, err := protocol.CanonicalPrefix(p)
		if err != nil {
			return nil, err
		}
		g.staticRules = append(g.staticRules, rule{prefix: cp, origin: "static:cidr"})
	}
	for _, s := range cfg.K8sProtectedCIDRs {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, fmt.Errorf("invalid K8s CIDR %q: %w", s, err)
		}
		cp, err := protocol.CanonicalPrefix(p)
		if err != nil {
			return nil, err
		}
		g.staticRules = append(g.staticRules, rule{prefix: cp, origin: "k8s:protected"})
	}

	g.rebuildLocked()
	return g, nil
}

func (g *Guard) rebuildLocked() {
	s := &snapshot{}
	add := func(r rule) {
		if r.prefix.Addr().Is4() {
			s.v4 = append(s.v4, r)
		} else {
			s.v6 = append(s.v6, r)
		}
	}
	for _, r := range g.staticRules {
		add(r)
	}
	for _, list := range g.dynamicSources {
		for _, r := range list {
			add(r)
		}
	}
	g.snap.Store(s)
}

// IsProtectedAddr reports whether addr matches any protected entry.
func (g *Guard) IsProtectedAddr(addr netip.Addr) (bool, string) {
	if !addr.IsValid() {
		return false, ""
	}
	unmapped := addr.Unmap()
	return g.IsProtectedPrefix(netip.PrefixFrom(unmapped, unmapped.BitLen()))
}

// IsProtectedPrefix reports whether prefix equals, lies inside, or overlaps any protected entry.
// Wide IPv6 prefixes overlapping ::ffff:0:0/96 are treated as covering all IPv4 space.
func (g *Guard) IsProtectedPrefix(prefix netip.Prefix) (bool, string) {
	cp, err := protocol.CanonicalPrefix(prefix)
	if err != nil {
		return true, "invalid:fail_safe"
	}
	s := g.snap.Load()
	if s == nil {
		return false, ""
	}
	if cp.Addr().Is4() {
		for _, r := range s.v4 {
			if cp.Overlaps(r.prefix) {
				return true, r.origin
			}
		}
		return false, ""
	}
	// IPv6: check wide prefix overlapping IPv4-mapped space (::ffff:0:0/96)
	if len(s.v4) > 0 && cp.Overlaps(mappedV4All) {
		return true, "mapped_ipv4:" + s.v4[0].origin
	}
	for _, r := range s.v6 {
		if cp.Overlaps(r.prefix) {
			return true, r.origin
		}
	}
	return false, ""
}

// SetDynamic atomically replaces entries for source and clears its failure flags.
func (g *Guard) SetDynamic(source string, entries []netip.Prefix) error {
	rules := make([]rule, 0, len(entries))
	for _, p := range entries {
		cp, err := protocol.CanonicalPrefix(p)
		if err != nil {
			return fmt.Errorf("dynamic source %q invalid prefix %v: %w", source, p, err)
		}
		rules = append(rules, rule{prefix: cp, origin: "dynamic:" + source})
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.dynamicSources[source] = rules
	delete(g.failedInit, source)
	delete(g.failedRefresh, source)
	g.rebuildLocked()
	return nil
}

// MarkDynamicInitFailed records that a required dynamic source has never loaded.
func (g *Guard) MarkDynamicInitFailed(source string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, loaded := g.dynamicSources[source]; !loaded {
		g.failedInit[source] = true
	}
}

// MarkDynamicRefreshFailed records a refresh failure while keeping last-known-good entries.
func (g *Guard) MarkDynamicRefreshFailed(source string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, loaded := g.dynamicSources[source]; loaded {
		g.failedRefresh[source] = true
	} else {
		g.failedInit[source] = true
	}
}

// FailClosed reports true if any required dynamic source failed initial load and has no cached entries.
func (g *Guard) FailClosed() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.failedInit) > 0
}

// SetActiveSessions registers currently authenticated admin SSH/RDP session IPs for policy-change safety.
func (g *Guard) SetActiveSessions(addrs []netip.Addr) {
	prefixes := make([]netip.Prefix, 0, len(addrs))
	for _, a := range addrs {
		if !a.IsValid() {
			continue
		}
		u := a.Unmap()
		prefixes = append(prefixes, netip.PrefixFrom(u, u.BitLen()))
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.activeSessions = prefixes
}

// ClearActiveSessions removes temporary authenticated session guards after policy confirmation.
func (g *Guard) ClearActiveSessions() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.activeSessions = nil
}

// IsProtectedForPolicyChange checks both permanent invariants and authenticated active sessions.
func (g *Guard) IsProtectedForPolicyChange(prefix netip.Prefix) (bool, string) {
	if ok, origin := g.IsProtectedPrefix(prefix); ok {
		return true, origin
	}
	cp, err := protocol.CanonicalPrefix(prefix)
	if err != nil {
		return true, "invalid:fail_safe"
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, sess := range g.activeSessions {
		if cp.Addr().Is4() == sess.Addr().Is4() && cp.Overlaps(sess) {
			return true, "active_session"
		}
		if cp.Addr().Is6() && sess.Addr().Is4() && cp.Overlaps(mappedV4All) {
			return true, "active_session"
		}
	}
	return false, ""
}

// Snapshot returns a copy of all currently protected static and dynamic prefixes.
func (g *Guard) Snapshot() []netip.Prefix {
	s := g.snap.Load()
	if s == nil {
		return nil
	}
	out := make([]netip.Prefix, 0, len(s.v4)+len(s.v6))
	for _, r := range s.v4 {
		out = append(out, r.prefix)
	}
	for _, r := range s.v6 {
		out = append(out, r.prefix)
	}
	return out
}
