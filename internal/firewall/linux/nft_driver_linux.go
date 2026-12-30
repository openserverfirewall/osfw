//go:build linux

package linuxfw

import (
	"bytes"
	"context"
	"fmt"
	"net/netip"
	"os/exec"
	"strings"
	"sync"

	"github.com/openserverfirewall/osfw/internal/firewall"
	"github.com/openserverfirewall/osfw/pkg/protocol"
)

// NftDriver executes atomic nftables transactions strictly scoped to `table inet nlkfw`.
type NftDriver struct {
	mu               sync.Mutex
	nftBin           string
	mode             string
	filterPrerouting bool
	active           map[netip.Prefix]protocol.BanRequest
}

func NewNftDriver(nftBin, mode string, filterPrerouting bool) firewall.Driver {
	if nftBin == "" {
		nftBin = "nft"
	}
	return &NftDriver{
		nftBin:           nftBin,
		mode:             mode,
		filterPrerouting: filterPrerouting,
		active:           make(map[netip.Prefix]protocol.BanRequest),
	}
}

func (d *NftDriver) Name() string { return "nftables(" + d.mode + ")" }

func (d *NftDriver) runScript(ctx context.Context, script string) error {
	if strings.TrimSpace(script) == "" {
		return nil
	}
	cmd := exec.CommandContext(ctx, d.nftBin, "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("nft apply failed: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

func (d *NftDriver) EnsureReady(ctx context.Context) error {
	return exec.CommandContext(ctx, d.nftBin, "list", "tables").Run()
}

func (d *NftDriver) ApplyBatch(ctx context.Context, add []protocol.BanRequest, remove []netip.Prefix) error {
	d.mu.Lock()
	var rems []BanRemoval
	for _, p := range remove {
		cp, err := protocol.CanonicalPrefix(p)
		if err != nil {
			d.mu.Unlock()
			return err
		}
		if cur, ok := d.active[cp]; ok {
			rems = append(rems, BanRemoval{Prefix: cp, Direction: cur.Direction})
		}
	}
	d.mu.Unlock()

	script, err := RenderNftBatchTargeted(add, rems)
	if err != nil {
		return err
	}
	if err := d.runScript(ctx, script); err != nil {
		return err
	}
	d.mu.Lock()
	for _, r := range add {
		if n, err := r.Normalize(); err == nil {
			d.active[n.Target] = n
		}
	}
	for _, rem := range rems {
		delete(d.active, rem.Prefix)
	}
	d.mu.Unlock()
	return nil
}

func (d *NftDriver) SyncFeedSet(ctx context.Context, feedName string, cidrs []netip.Prefix) error {
	script, err := RenderNftFeedSwap(feedName, cidrs)
	if err != nil {
		return err
	}
	return d.runScript(ctx, script)
}

func (d *NftDriver) SyncPolicy(ctx context.Context, policyBytes []byte) error {
	return d.runScript(ctx, string(policyBytes))
}

func (d *NftDriver) ListActive(context.Context) ([]protocol.BanRequest, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]protocol.BanRequest, 0, len(d.active))
	for _, r := range d.active {
		out = append(out, r)
	}
	return out, nil
}

func (d *NftDriver) HealthCheck(ctx context.Context) error {
	return exec.CommandContext(ctx, d.nftBin, "list", "table", "inet", "nlkfw").Run()
}

func (d *NftDriver) Rollback(ctx context.Context, snapshot []byte) error {
	return d.runScript(ctx, string(snapshot))
}
