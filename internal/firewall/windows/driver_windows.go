//go:build windows

package winfw

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"sync"
	"time"

	"github.com/openserverfirewall/osfw/internal/firewall"
	"github.com/openserverfirewall/osfw/pkg/protocol"
)

// CmdRunner executes netsh directly with an argument slice (no shell).
type CmdRunner func(ctx context.Context, bin string, args ...string) (string, error)

func defaultNetshRunner(ctx context.Context, bin string, args ...string) (string, error) {
	out, err := exec.CommandContext(ctx, bin, args...).CombinedOutput()
	return string(out), err
}

// WindowsDriver manages strictly scoped `nlkfw-block-*` Windows Firewall rules with
// userspace TTL expiry tracking. Requires no kernel .sys driver signing.
type WindowsDriver struct {
	mu      sync.Mutex
	runner  CmdRunner
	active  map[netip.Prefix]banEntry
}

type banEntry struct {
	req       protocol.BanRequest
	expiresAt time.Time
}

func NewWindowsDriver(runner CmdRunner) firewall.Driver {
	if runner == nil {
		runner = defaultNetshRunner
	}
	return &WindowsDriver{
		runner: runner,
		active: make(map[netip.Prefix]banEntry),
	}
}

func (d *WindowsDriver) Name() string { return "windows_netfw" }

func (d *WindowsDriver) EnsureReady(ctx context.Context) error {
	_, err := d.runner(ctx, "netsh", "advfirewall", "show", "allprofiles", "state")
	return err
}

func (d *WindowsDriver) ApplyBatch(ctx context.Context, add []protocol.BanRequest, remove []netip.Prefix) error {
	now := time.Now().UTC()
	for _, br := range add {
		n, err := br.Normalize()
		if err != nil {
			return err
		}
		for _, old := range BuildNetshDeleteArgs(n.Target, protocol.DirectionBoth) {
			_, _ = d.runner(ctx, "netsh", old...)
		}
		for _, old := range BuildNetshDeleteArgs(n.Target, protocol.DirectionInbound) {
			_, _ = d.runner(ctx, "netsh", old...)
		}
		for _, args := range BuildNetshAddArgs(n) {
			if out, err := d.runner(ctx, "netsh", args...); err != nil {
				return fmt.Errorf("netsh add failed: %w (%s)", err, out)
			}
		}
		var exp time.Time
		if n.Duration > 0 {
			exp = now.Add(n.Duration)
		}
		d.mu.Lock()
		d.active[n.Target] = banEntry{req: n, expiresAt: exp}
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
		dirs := []protocol.Direction{cur.req.Direction}
		if !ok {
			dirs = []protocol.Direction{protocol.DirectionBoth, protocol.DirectionInbound}
		}
		for _, dir := range dirs {
			for _, args := range BuildNetshDeleteArgs(cp, dir) {
				_, _ = d.runner(ctx, "netsh", args...)
			}
		}
		d.mu.Lock()
		delete(d.active, cp)
		d.mu.Unlock()
	}
	return nil
}

// ReconcileExpired removes temporary bans whose userspace TTL has elapsed.
func (d *WindowsDriver) ReconcileExpired(ctx context.Context, now time.Time) error {
	d.mu.Lock()
	var expired []netip.Prefix
	for p, entry := range d.active {
		if !entry.expiresAt.IsZero() && !now.Before(entry.expiresAt) {
			expired = append(expired, p)
		}
	}
	d.mu.Unlock()
	if len(expired) == 0 {
		return nil
	}
	return d.ApplyBatch(ctx, nil, expired)
}

func (d *WindowsDriver) SyncFeedSet(context.Context, string, []netip.Prefix) error { return nil }
func (d *WindowsDriver) SyncPolicy(context.Context, []byte) error                   { return nil }

func (d *WindowsDriver) ListActive(context.Context) ([]protocol.BanRequest, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]protocol.BanRequest, 0, len(d.active))
	for _, e := range d.active {
		out = append(out, e.req)
	}
	return out, nil
}

func (d *WindowsDriver) HealthCheck(ctx context.Context) error {
	return d.EnsureReady(ctx)
}

func (d *WindowsDriver) Rollback(context.Context, []byte) error {
	return errors.New("rollback not supported on windows_netfw backend")
}
