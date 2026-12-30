package core

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/openserverfirewall/osfw/internal/advisory"
	"github.com/openserverfirewall/osfw/internal/alert"
	"github.com/openserverfirewall/osfw/internal/audit"
	"github.com/openserverfirewall/osfw/internal/correlate"
	"github.com/openserverfirewall/osfw/internal/detect"
	"github.com/openserverfirewall/osfw/internal/docker"
	"github.com/openserverfirewall/osfw/internal/event"
	"github.com/openserverfirewall/osfw/internal/firewall"
	"github.com/openserverfirewall/osfw/internal/inventory"
	"github.com/openserverfirewall/osfw/internal/ipc"
	linuxlogs "github.com/openserverfirewall/osfw/internal/logs/linux"
	"github.com/openserverfirewall/osfw/internal/policy"
	"github.com/openserverfirewall/osfw/internal/store"
	"github.com/openserverfirewall/osfw/internal/whitelist"
	"github.com/openserverfirewall/osfw/pkg/protocol"
)

// Expirer is optionally implemented by drivers with userspace TTL tracking (e.g. Windows).
type Expirer interface {
	ReconcileExpired(ctx context.Context, now time.Time) error
}

// PolicyRenderer compiles policy, whitelist, active bans, and Docker info into a driver-native ruleset script.
type PolicyRenderer func(p policy.Policy, wl []netip.Prefix, activeBans []protocol.BanRequest, dInfo docker.Info) ([]byte, error)

// Daemon orchestrates event ingestion, detection, correlation, safe firewall enforcement,
// persistent dead-man's switch recovery, and local IPC handling.
type Daemon struct {
	eff            *policy.EffectivePolicy
	guard          *whitelist.Guard
	rawDrv         firewall.Driver
	safeDrv        *firewall.SafeDriver
	queue          *firewall.ActionQueue
	ring           *event.RingBuffer
	detector       *detect.Engine
	buckets        *detect.LeakyBucketEngine
	advisories     *advisory.Engine
	correlator     *correlate.Engine
	parser         *linuxlogs.Parser
	trustedProxies []netip.Prefix
	sources        []attachedSource
	dockerInfo     docker.Info
	dockerDetector func() docker.Info
	invItems       []inventory.Component
	invFind        []advisory.Finding
	osFamily       string
	notifier       *alert.Notifier
	policyRenderer PolicyRenderer
	store          *store.Store
	auditLog       *audit.Log

	confirmMu sync.Mutex
	mu        sync.Mutex
	stopCh    chan struct{}
	doneCh    chan struct{}
	started   bool
}

// SetDockerDetector registers a periodic Docker bridge/subnet discovery callback so networks
// created after daemon startup are automatically protected and synced into nftables.
func (d *Daemon) SetDockerDetector(fn func() docker.Info) {
	d.mu.Lock()
	d.dockerDetector = fn
	d.mu.Unlock()
}

func dockerInfoEqual(a, b docker.Info) bool {
	return a.Detected == b.Detected && slices.Equal(a.Bridges, b.Bridges) && slices.Equal(a.Subnets, b.Subnets)
}

// RefreshDocker re-runs the registered Docker detector and updates guard/ruleset only on change.
func (d *Daemon) RefreshDocker(ctx context.Context) (bool, error) {
	d.mu.Lock()
	fn := d.dockerDetector
	prev := d.dockerInfo
	dryRun := d.eff.Policy.DryRun
	d.mu.Unlock()
	if fn == nil {
		return false, nil
	}
	next := fn()
	if dockerInfoEqual(prev, next) {
		return false, nil
	}
	d.ProtectDocker(next)
	if !dryRun {
		if err := d.syncPolicyRuleset(ctx); err != nil {
			return true, err
		}
	}
	if d.auditLog != nil {
		_, _ = d.auditLog.Append("docker", "refresh", "daemon", "", map[string]any{
			"bridges": next.Bridges,
			"subnets": len(next.Subnets),
		})
	}
	return true, nil
}

// SetOSFamily informs the advisory engine of the host distro family for upgrade command hints.
func (d *Daemon) SetOSFamily(fam string) {
	d.mu.Lock()
	d.osFamily = fam
	d.mu.Unlock()
}

// SetNotifier attaches an optional rate-limited webhook notifier for bans and critical/high CVE advisories.
func (d *Daemon) SetNotifier(n *alert.Notifier) {
	d.mu.Lock()
	d.notifier = n
	d.mu.Unlock()
}

// LoadAdvisoryFeed adds a strictly validated custom CVE/RE2 advisory feed to the live daemon.
func (d *Daemon) LoadAdvisoryFeed(f *advisory.LoadedFeed) {
	if d.advisories != nil && f != nil {
		d.advisories.AddFeed(f)
	}
}

// SetPolicyRenderer registers an optional driver-specific ruleset compiler (e.g. nftables with Docker support)
// invoked automatically on Start and Reload when DryRun is false.
func (d *Daemon) SetPolicyRenderer(fn PolicyRenderer) {
	d.mu.Lock()
	d.policyRenderer = fn
	d.mu.Unlock()
}

func (d *Daemon) syncPolicyRuleset(ctx context.Context) error {
	d.mu.Lock()
	fn := d.policyRenderer
	p := d.eff.Policy
	dInfo := d.dockerInfo
	d.mu.Unlock()
	if fn == nil || p.DryRun {
		return nil
	}
	active, _ := d.rawDrv.ListActive(ctx)
	script, err := fn(p, d.guard.Snapshot(), active, dInfo)
	if err != nil {
		return fmt.Errorf("render firewall policy failed: %w", err)
	}
	if err := d.rawDrv.SyncPolicy(ctx, script); err != nil {
		return fmt.Errorf("sync firewall policy failed: %w", err)
	}
	return nil
}

func NewDaemon(eff *policy.EffectivePolicy, drv firewall.Driver, st *store.Store, al *audit.Log) (*Daemon, error) {
	if eff == nil || drv == nil || st == nil {
		return nil, errors.New("policy, driver, and store are required")
	}
	p := eff.Policy
	guard, err := whitelist.New(whitelist.Config{
		StaticIPs:         p.Whitelist.StaticIPs,
		StaticCIDRs:       p.Whitelist.StaticCIDRs,
		IncludeLoopback:   p.Whitelist.IncludeLoopback,
		IncludePrivate:    p.Whitelist.IncludePrivate,
		K8sProtectedCIDRs: p.Whitelist.K8sProtectedCIDRs,
	})
	if err != nil {
		return nil, fmt.Errorf("init whitelist guard: %w", err)
	}
	ttl := time.Hour
	if p.Bans.DefaultTTL != "" {
		if d, err := time.ParseDuration(p.Bans.DefaultTTL); err == nil && d >= 0 {
			ttl = d
		}
	}
	dir := protocol.Direction(p.Bans.Direction)
	if !dir.Valid() {
		dir = protocol.DirectionBoth
	}
	safeDrv := firewall.NewSafeDriver(drv, guard, p.DryRun)
	queue := firewall.NewActionQueue(safeDrv, 25*time.Millisecond)
	return &Daemon{
		eff:      eff,
		guard:    guard,
		rawDrv:   drv,
		safeDrv:  safeDrv,
		queue:    queue,
		ring:       event.NewRingBuffer(32768),
		detector:   detect.NewEngine(detect.Config{}),
		advisories: advisory.NewEngine(),
		correlator: correlate.New(correlate.Config{
			HalfLife:         30 * time.Minute,
			TempBanThreshold: 70,
			PermBanThreshold: 95,
			TempBanTTL:       ttl,
			SubnetAutoBan:    p.Bans.SubnetAutoBan,
			Direction:        dir,
			MaxTrackedIPs:    50000,
		}, guard),
		store:    st,
		auditLog: al,
	}, nil
}

// Start ensures the firewall driver is ready (in live mode), syncs the compiled policy ruleset
// (including zero-config Docker rules if registered), recovers any overdue dead-man's switch rollback,
// starts the firewall queue, and begins polling/draining.
func (d *Daemon) Start(ctx context.Context) error {
	if !d.eff.Policy.DryRun {
		if err := d.safeDrv.EnsureReady(ctx); err != nil {
			return fmt.Errorf("firewall driver EnsureReady failed: %w", err)
		}
		if err := d.syncPolicyRuleset(ctx); err != nil {
			return err
		}
	}
	if err := d.recoverPendingConfirm(ctx, time.Now().UTC()); err != nil {
		return err
	}
	d.mu.Lock()
	if d.started {
		d.mu.Unlock()
		return nil
	}
	d.stopCh = make(chan struct{})
	d.doneCh = make(chan struct{})
	stopCh := d.stopCh
	doneCh := d.doneCh
	d.started = true
	d.mu.Unlock()

	d.queue.Start(ctx)

	go func() {
		defer close(doneCh)
		drainTicker := time.NewTicker(50 * time.Millisecond)
		defer drainTicker.Stop()
		pollTicker := time.NewTicker(500 * time.Millisecond)
		defer pollTicker.Stop()
		confirmTicker := time.NewTicker(1 * time.Second)
		defer confirmTicker.Stop()
		dockerTicker := time.NewTicker(30 * time.Second)
		defer dockerTicker.Stop()
		for {
			select {
			case <-ctx.Done():
				d.drainEvents(time.Now().UTC())
				return
			case <-stopCh:
				d.drainEvents(time.Now().UTC())
				return
			case <-drainTicker.C:
				d.drainEvents(time.Now().UTC())
			case <-pollTicker.C:
				_ = d.PollSourcesOnce(time.Now().UTC())
			case <-dockerTicker.C:
				if _, err := d.RefreshDocker(ctx); err != nil && d.auditLog != nil {
					_, _ = d.auditLog.Append("docker", "refresh_error", "daemon", "", map[string]any{"error": err.Error()})
				}
			case <-confirmTicker.C:
				now := time.Now().UTC()
				if err := d.recoverPendingConfirm(ctx, now); err != nil && d.auditLog != nil {
					_, _ = d.auditLog.Append("policy", "deadman_error", "daemon", "", map[string]any{"error": err.Error()})
				}
				if exp, ok := d.rawDrv.(Expirer); ok && !d.eff.Policy.DryRun {
					if err := exp.ReconcileExpired(ctx, now); err != nil && d.auditLog != nil {
						_, _ = d.auditLog.Append("firewall", "expire_error", "daemon", "", map[string]any{"error": err.Error()})
					}
				}
				d.correlator.Prune(now)
				d.detector.Prune(now)
				if d.buckets != nil {
					d.buckets.Prune(now)
				}
			}
		}
	}()
	return nil
}

func (d *Daemon) Stop() {
	d.mu.Lock()
	if !d.started {
		d.mu.Unlock()
		return
	}
	d.started = false
	stopCh := d.stopCh
	doneCh := d.doneCh
	d.mu.Unlock()
	close(stopCh)
	<-doneCh
	d.queue.Stop()
}

func (d *Daemon) Flush(ctx context.Context) error {
	d.drainEvents(time.Now().UTC())
	return d.queue.Flush(ctx)
}

func (d *Daemon) drainEvents(now time.Time) {
	batch := d.ring.PopBatch(256)
	for _, ev := range batch {
		// Clamp untrusted future/very-stale timestamps to now so decay cannot be bypassed.
		ts := ev.Timestamp
		if ts.IsZero() || ts.After(now.Add(5*time.Second)) || ts.Before(now.Add(-24*time.Hour)) {
			ts = now
		}
		dec := d.correlator.Process(ev, ts)
		if dec.Action != "none" && dec.Request != nil {
			if err := d.queue.EnqueueBan(*dec.Request); err != nil {
				continue
			}
			if d.auditLog != nil {
				_, _ = d.auditLog.Append("correlate", dec.Action, "daemon", dec.Request.Target.String(), map[string]any{
					"score":   dec.Score,
					"layers":  dec.Layers,
					"dry_run": d.eff.Policy.DryRun,
				})
			}
		}
	}
}

func (d *Daemon) recoverPendingConfirm(ctx context.Context, now time.Time) error {
	d.confirmMu.Lock()
	defer d.confirmMu.Unlock()

	pc := d.store.Get().PendingConfirm
	if pc == nil || now.Before(pc.Deadline) {
		return nil
	}
	var snap []byte
	if pc.SnapshotPath != "" {
		b, err := os.ReadFile(pc.SnapshotPath)
		if err != nil {
			return fmt.Errorf("read dead-man's switch snapshot %q: %w", pc.SnapshotPath, err)
		}
		snap = b
	}
	if err := d.safeDrv.Rollback(ctx, snap); err != nil {
		return fmt.Errorf("dead-man's switch rollback failed: %w", err)
	}
	if err := d.store.Update(func(s *store.State) error {
		if s.PendingConfirm != nil && s.PendingConfirm.ID == pc.ID && !now.Before(s.PendingConfirm.Deadline) {
			s.PendingConfirm = nil
		}
		return nil
	}); err != nil {
		return err
	}
	if d.auditLog != nil {
		_, _ = d.auditLog.Append("policy", "deadman_rollback", "daemon", pc.ID, map[string]any{"reason": pc.Reason})
	}
	return nil
}

// ConfirmPolicy cancels an active dead-man's switch window for id.
func (d *Daemon) ConfirmPolicy(id string) error {
	d.confirmMu.Lock()
	defer d.confirmMu.Unlock()

	pc := d.store.Get().PendingConfirm
	if pc == nil {
		return errors.New("no pending policy confirmation")
	}
	if id != "" && pc.ID != id {
		return fmt.Errorf("confirm id mismatch: got %q want %q", id, pc.ID)
	}
	if err := d.store.Update(func(s *store.State) error {
		if s.PendingConfirm != nil && s.PendingConfirm.ID == pc.ID {
			s.PendingConfirm = nil
		}
		return nil
	}); err != nil {
		return err
	}
	if d.auditLog != nil {
		_, _ = d.auditLog.Append("policy", "confirm", "operator", pc.ID, nil)
	}
	return nil
}

// Handle executes authorized local IPC requests against daemon subsystems.
func (d *Daemon) Handle(ctx context.Context, req ipc.Request) ipc.Response {
	switch req.Op {
	case "submit_event":
		if req.Event == nil {
			return ipc.Response{OK: false, Error: "missing event payload"}
		}
		dropped := d.ring.Push(*req.Event)
		return ipc.Response{OK: true, Data: map[string]any{"dropped": dropped}}
	case "apply_ban":
		if req.Ban == nil {
			return ipc.Response{OK: false, Error: "missing ban payload"}
		}
		n, err := req.Ban.Normalize()
		if err != nil {
			return ipc.Response{OK: false, Error: err.Error()}
		}
		if prot, origin := d.guard.IsProtectedPrefix(n.Target); prot {
			return ipc.Response{OK: false, Error: fmt.Sprintf("refused ban on protected prefix %s (%s)", n.Target, origin)}
		}
		if err := d.queue.EnqueueBan(n); err != nil {
			return ipc.Response{OK: false, Error: err.Error()}
		}
		if err := d.queue.Flush(ctx); err != nil {
			return ipc.Response{OK: false, Error: err.Error()}
		}
		if d.auditLog != nil {
			_, _ = d.auditLog.Append("ban", "apply", "ipc", n.Target.String(), map[string]any{"reason": n.Reason, "dry_run": d.eff.Policy.DryRun})
		}
		return ipc.Response{OK: true, Data: map[string]any{"dry_run": d.eff.Policy.DryRun}}
	case "remove_ban":
		p, err := netip.ParsePrefix(req.Target)
		if err != nil {
			addr, aerr := netip.ParseAddr(req.Target)
			if aerr != nil {
				return ipc.Response{OK: false, Error: "invalid target IP/CIDR"}
			}
			u := addr.Unmap()
			p = netip.PrefixFrom(u, u.BitLen())
		}
		if err := d.queue.EnqueueUnban(p); err != nil {
			return ipc.Response{OK: false, Error: err.Error()}
		}
		if err := d.queue.Flush(ctx); err != nil {
			return ipc.Response{OK: false, Error: err.Error()}
		}
		if d.auditLog != nil {
			_, _ = d.auditLog.Append("ban", "remove", "ipc", p.String(), map[string]any{"dry_run": d.eff.Policy.DryRun})
		}
		return ipc.Response{OK: true, Data: map[string]any{"dry_run": d.eff.Policy.DryRun}}
	case "confirm_policy":
		if err := d.ConfirmPolicy(req.Target); err != nil {
			return ipc.Response{OK: false, Error: err.Error()}
		}
		return ipc.Response{OK: true}
	case "explain_ip":
		addr, err := netip.ParseAddr(req.Target)
		if err != nil {
			return ipc.Response{OK: false, Error: "invalid IP address"}
		}
		return ipc.Response{OK: true, Data: d.correlator.Explain(addr, time.Now().UTC())}
	case "list_bans":
		bans, err := d.rawDrv.ListActive(ctx)
		if err != nil {
			return ipc.Response{OK: false, Error: err.Error()}
		}
		return ipc.Response{OK: true, Data: bans}
	case "status":
		d.mu.Lock()
		dInfo := d.dockerInfo
		invItems := append([]inventory.Component(nil), d.invItems...)
		invFind := append([]advisory.Finding(nil), d.invFind...)
		mode := d.eff.Policy.Mode
		dryRun := d.eff.Policy.DryRun
		d.mu.Unlock()
		return ipc.Response{OK: true, Data: map[string]any{
			"mode":         mode,
			"dry_run":      dryRun,
			"ring_len":     d.ring.Len(),
			"ring_dropped": d.ring.Dropped(),
			"tracked_ips":  d.correlator.TrackedCount(),
			"top_threats":  d.correlator.ExportTop(time.Now().UTC(), 10),
			"rejected":     d.safeDrv.RejectedCount(),
			"pending":      d.store.Get().PendingConfirm,
			"docker":       dInfo,
			"inventory":    invItems,
			"advisories":   invFind,
		}}
	default:
		return ipc.Response{OK: false, Error: fmt.Sprintf("unknown op %q", req.Op)}
	}
}
