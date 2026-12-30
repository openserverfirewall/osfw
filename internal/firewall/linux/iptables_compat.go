package linuxfw

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/openserverfirewall/osfw/pkg/protocol"
)

var errNotFound = errors.New("not found")

// IptablesDriver is a strictly isolated legacy backend for CentOS 7 / kernels < 5.4.
// Uses dedicated chains `NLKFW_BAN_IN` and `NLKFW_BAN_OUT` plus ipsets `nlkfw_*`.
// NEVER runs `iptables -F`.
type IptablesDriver struct {
	mu       sync.Mutex
	iptBin   string
	ip6tBin  string
	ipsetBin string
	runner   CmdRunner
	active   map[netip.Prefix]protocol.BanRequest
}

func NewIptablesDriver(iptBin, ip6tBin, ipsetBin string, runner CmdRunner) *IptablesDriver {
	if iptBin == "" {
		iptBin = "iptables"
	}
	if ip6tBin == "" {
		ip6tBin = "ip6tables"
	}
	if ipsetBin == "" {
		ipsetBin = "ipset"
	}
	if runner == nil {
		runner = defaultExecRunner
	}
	return &IptablesDriver{
		iptBin:   iptBin,
		ip6tBin:  ip6tBin,
		ipsetBin: ipsetBin,
		runner:   runner,
		active:   make(map[netip.Prefix]protocol.BanRequest),
	}
}

func (d *IptablesDriver) Name() string { return "iptables_legacy" }

func ipsetNameFor(p netip.Prefix, dir protocol.Direction) string {
	if p.Addr().Is4() {
		if dir == protocol.DirectionInbound {
			return "nlkfw_in_v4"
		}
		return "nlkfw_both_v4"
	}
	if dir == protocol.DirectionInbound {
		return "nlkfw_in_v6"
	}
	return "nlkfw_both_v6"
}

// shortFeedSetName guarantees ipset names stay strictly <= 31 chars (IPSET_MAXNAMELEN).
func shortFeedSetName(feedName, verSuffix string) string {
	safe := sanitizeFeedName(feedName)
	if len(safe) > 12 {
		sum := sha256.Sum256([]byte(feedName))
		safe = safe[:6] + "_" + hex.EncodeToString(sum[:])[:5]
	}
	return "nlkfw_f_" + safe + verSuffix
}

func (d *IptablesDriver) ensureChainRule(ctx context.Context, bin, chain string, ruleArgs ...string) error {
	check := append([]string{"-C", chain}, ruleArgs...)
	if _, err := d.runner(ctx, bin, check...); err == nil {
		return nil
	}
	add := append([]string{"-A", chain}, ruleArgs...)
	_, err := d.runner(ctx, bin, add...)
	return err
}

func (d *IptablesDriver) EnsureReady(ctx context.Context) error {
	sets := []struct {
		name string
		fam  string
	}{
		{"nlkfw_both_v4", "inet"},
		{"nlkfw_in_v4", "inet"},
		{"nlkfw_both_v6", "inet6"},
		{"nlkfw_in_v6", "inet6"},
	}
	for _, s := range sets {
		if _, err := d.runner(ctx, d.ipsetBin, "create", s.name, "hash:net", "family", s.fam, "timeout", "0", "maxelem", "262144", "-exist"); err != nil {
			return fmt.Errorf("ipset create %s: %w", s.name, err)
		}
	}

	wire := func(bin, bothSet, inSet string) error {
		for _, ch := range []string{"NLKFW_BAN_IN", "NLKFW_BAN_OUT"} {
			if _, err := d.runner(ctx, bin, "-nL", ch); err != nil {
				if _, cerr := d.runner(ctx, bin, "-N", ch); cerr != nil {
					return fmt.Errorf("%s -N %s: %w", bin, ch, cerr)
				}
			}
		}
		if err := d.ensureChainRule(ctx, bin, "NLKFW_BAN_IN", "-m", "set", "--match-set", bothSet, "src", "-j", "DROP"); err != nil {
			return err
		}
		if err := d.ensureChainRule(ctx, bin, "NLKFW_BAN_IN", "-m", "set", "--match-set", inSet, "src", "-j", "DROP"); err != nil {
			return err
		}
		if err := d.ensureChainRule(ctx, bin, "NLKFW_BAN_OUT", "-m", "set", "--match-set", bothSet, "dst", "-j", "DROP"); err != nil {
			return err
		}
		if _, err := d.runner(ctx, bin, "-C", "INPUT", "-j", "NLKFW_BAN_IN"); err != nil {
			if _, ierr := d.runner(ctx, bin, "-I", "INPUT", "1", "-j", "NLKFW_BAN_IN"); ierr != nil {
				return ierr
			}
		}
		if _, err := d.runner(ctx, bin, "-C", "OUTPUT", "-j", "NLKFW_BAN_OUT"); err != nil {
			if _, ierr := d.runner(ctx, bin, "-I", "OUTPUT", "1", "-j", "NLKFW_BAN_OUT"); ierr != nil {
				return ierr
			}
		}
		return nil
	}
	if err := wire(d.iptBin, "nlkfw_both_v4", "nlkfw_in_v4"); err != nil {
		return err
	}
	return wire(d.ip6tBin, "nlkfw_both_v6", "nlkfw_in_v6")
}

func (d *IptablesDriver) ApplyBatch(ctx context.Context, add []protocol.BanRequest, remove []netip.Prefix) error {
	for _, br := range add {
		n, err := br.Normalize()
		if err != nil {
			return err
		}
		set := ipsetNameFor(n.Target, n.Direction)
		args := []string{"add", set, formatElem(n.Target), "-exist"}
		if n.Duration > 0 {
			secs := int64(n.Duration / time.Second)
			if secs < 1 {
				secs = 1
			}
			args = append(args, "timeout", strconv.FormatInt(secs, 10))
		}
		if _, err := d.runner(ctx, d.ipsetBin, args...); err != nil {
			return err
		}
		d.mu.Lock()
		d.active[n.Target] = n
		d.mu.Unlock()
	}
	for _, p := range remove {
		cp, err := protocol.CanonicalPrefix(p)
		if err != nil {
			return err
		}
		d.mu.Lock()
		cur, ok := d.active[cp]
		d.mu.Unlock()
		sets := []string{ipsetNameFor(cp, cur.Direction)}
		if !ok {
			sets = []string{ipsetNameFor(cp, protocol.DirectionBoth), ipsetNameFor(cp, protocol.DirectionInbound)}
		}
		for _, set := range sets {
			if out, err := d.runner(ctx, d.ipsetBin, "del", set, formatElem(cp), "-exist"); err != nil {
				return fmt.Errorf("ipset del %s %s: %w (%s)", set, cp, err, out)
			}
		}
		d.mu.Lock()
		delete(d.active, cp)
		d.mu.Unlock()
	}
	return nil
}

func (d *IptablesDriver) SyncFeedSet(ctx context.Context, feedName string, cidrs []netip.Prefix) error {
	v4, v6 := splitPrefixes(cidrs)
	swap := func(bin, base, fam string, elems []string) error {
		tmp := base + "_tmp"
		maxElem := len(elems)
		if maxElem < 262144 {
			maxElem = 262144
		}
		ms := strconv.Itoa(maxElem)
		if _, err := d.runner(ctx, d.ipsetBin, "create", base, "hash:net", "family", fam, "maxelem", ms, "-exist"); err != nil {
			return err
		}
		if _, err := d.runner(ctx, d.ipsetBin, "create", tmp, "hash:net", "family", fam, "maxelem", ms, "-exist"); err != nil {
			return err
		}
		if _, err := d.runner(ctx, d.ipsetBin, "flush", tmp); err != nil {
			return err
		}
		for _, el := range elems {
			if _, err := d.runner(ctx, d.ipsetBin, "add", tmp, el, "-exist"); err != nil {
				return err
			}
		}
		if _, err := d.runner(ctx, d.ipsetBin, "swap", tmp, base); err != nil {
			return err
		}
		_, _ = d.runner(ctx, d.ipsetBin, "destroy", tmp)
		if err := d.ensureChainRule(ctx, bin, "NLKFW_BAN_IN", "-m", "set", "--match-set", base, "src", "-j", "DROP"); err != nil {
			return err
		}
		return d.ensureChainRule(ctx, bin, "NLKFW_BAN_OUT", "-m", "set", "--match-set", base, "dst", "-j", "DROP")
	}
	if err := swap(d.iptBin, shortFeedSetName(feedName, "_v4"), "inet", v4); err != nil {
		return err
	}
	return swap(d.ip6tBin, shortFeedSetName(feedName, "_v6"), "inet6", v6)
}

func (d *IptablesDriver) SyncPolicy(context.Context, []byte) error { return nil }

func (d *IptablesDriver) ListActive(context.Context) ([]protocol.BanRequest, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]protocol.BanRequest, 0, len(d.active))
	for _, r := range d.active {
		out = append(out, r)
	}
	return out, nil
}

func (d *IptablesDriver) HealthCheck(ctx context.Context) error {
	_, err := d.runner(ctx, d.iptBin, "-nL", "NLKFW_BAN_IN")
	return err
}

func (d *IptablesDriver) Rollback(context.Context, []byte) error {
	return errors.New("rollback is not supported in iptables_legacy mode")
}
