package core

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	linuxlogs "github.com/openserverfirewall/osfw/internal/logs/linux"
	"github.com/openserverfirewall/osfw/internal/policy"
	"github.com/openserverfirewall/osfw/internal/whitelist"
)

// Reload atomically applies validated policy changes (dry_run, static/K8s whitelist entries)
// without losing active dynamic ban state.
func (d *Daemon) Reload(eff *policy.EffectivePolicy) error {
	if eff == nil {
		return errors.New("policy cannot be nil")
	}
	if err := eff.Policy.Validate(); err != nil {
		return fmt.Errorf("reload rejected invalid policy: %w", err)
	}
	p := eff.Policy
	// Rebuild static + K8s protected entries inside the existing Guard via dynamic reload slot
	// (preserving hardcoded invariants and never leaving Guard empty).
	var entries []netip.Prefix
	for _, s := range p.Whitelist.StaticIPs {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return err
		}
		u := a.Unmap()
		entries = append(entries, netip.PrefixFrom(u, u.BitLen()))
	}
	for _, s := range p.Whitelist.StaticCIDRs {
		pref, err := netip.ParsePrefix(s)
		if err != nil {
			return err
		}
		entries = append(entries, pref)
	}
	for _, s := range p.Whitelist.K8sProtectedCIDRs {
		pref, err := netip.ParsePrefix(s)
		if err != nil {
			return err
		}
		entries = append(entries, pref)
	}

	trusted, err := p.ParsedTrustedProxies()
	if err != nil {
		return err
	}
	// Protect currently active admin SSH sessions across policy reloads so operators cannot lock themselves out.
	adminPorts := []int{22}
	for _, pt := range p.Ports.Inbound.TCP {
		if pt == 2222 || pt == 3389 {
			adminPorts = append(adminPorts, pt)
		}
	}
	d.guard.SetActiveSessions(DiscoverActiveAdminSessions(adminPorts))

	d.mu.Lock()
	d.eff = eff
	if p.TrustedProxies != nil {
		d.trustedProxies = trusted
		d.parser = linuxlogs.NewParser(trusted)
	}
	d.safeDrv.SetDryRun(p.DryRun)
	d.mu.Unlock()

	if err := d.guard.SetDynamic("config_reload", entries); err != nil {
		return err
	}
	if !p.DryRun {
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := d.syncPolicyRuleset(sctx); err != nil {
			return err
		}
	}
	_ = whitelist.Config{} // keep explicit package link
	if d.auditLog != nil {
		_, _ = d.auditLog.Append("policy", "reload", "operator", "", map[string]any{"dry_run": p.DryRun, "mode": p.Mode})
	}
	return nil
}
