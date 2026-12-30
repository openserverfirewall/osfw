package core

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/nlksoft/nlkfw/internal/audit"
	"github.com/nlksoft/nlkfw/internal/correlate"
	"github.com/nlksoft/nlkfw/internal/detect"
	"github.com/nlksoft/nlkfw/internal/event"
	"github.com/nlksoft/nlkfw/internal/firewall"
	"github.com/nlksoft/nlkfw/internal/ipc"
	"github.com/nlksoft/nlkfw/internal/policy"
	"github.com/nlksoft/nlkfw/internal/store"
	"github.com/nlksoft/nlkfw/internal/whitelist"
	"github.com/nlksoft/nlkfw/pkg/protocol"
)

// Daemon orchestrates event ingestion, detection, correlation, safe firewall enforcement,
// persistent dead-man's switch recovery, and local IPC handling.
type Daemon struct {
	eff       *policy.EffectivePolicy
	guard     *whitelist.Guard
	safeDrv   *firewall.SafeDriver
	queue     *firewall.ActionQueue
	ring      *event.RingBuffer
	detector  *detect.Engine
	correlator *correlate.Engine
	store     *store.Store
	auditLog  *audit.Log

	mu      sync.Mutex
	stopCh  chan struct{}
	doneCh  chan struct{}
	started bool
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
		safeDrv:  safeDrv,
		queue:    queue,
		ring:     event.NewRingBuffer(32768),
		detector: detect.NewEngine(detect.Config{}),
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

// Start recovers any overdue dead-man's switch rollback, starts the firewall queue,
// and begins draining the event ring buffer.
func (d *Daemon) Start(ctx context.Context) error {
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
		ticker := time.NewTicker(20 * time.Millisecond)
		defer ticker.Stop()
		confirmTicker := time.NewTicker(1 * time.Second)
		defer confirmTicker.Stop()
		for {
			select {
			case <-ctx.Done():
				d.drainEvents(time.Now().UTC())
				return
			case <-stopCh:
				d.drainEvents(time.Now().UTC())
				return
			case <-ticker.C:
				d.drainEvents(time.Now().UTC())
			case <-confirmTicker.C:
				_ = d.recoverPendingConfirm(ctx, time.Now().UTC())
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
		ts := ev.Timestamp
		if ts.IsZero() {
			ts = now
		}
		dec := d.correlator.Process(ev, ts)
		if dec.Action != "none" && dec.Request != nil {
			_ = d.queue.EnqueueBan(*dec.Request)
			if d.auditLog != nil {
				_, _ = d.auditLog.Append("correlate", dec.Action, "daemon", dec.Request.Target.String(), map[string]any{
					"score":  dec.Score,
					"layers": dec.Layers,
					"dry_run": d.eff.Policy.DryRun,
				})
			}
		}
	}
}

func (d *Daemon) recoverPendingConfirm(ctx context.Context, now time.Time) error {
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
		s.PendingConfirm = nil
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
	pc := d.store.Get().PendingConfirm
	if pc == nil {
		return errors.New("no pending policy confirmation")
	}
	if id != "" && pc.ID != id {
		return fmt.Errorf("confirm id mismatch: got %q want %q", id, pc.ID)
	}
	if err := d.store.Update(func(s *store.State) error {
		s.PendingConfirm = nil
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
		if err := d.safeDrv.ApplyBatch(ctx, []protocol.BanRequest{*req.Ban}, nil); err != nil {
			return ipc.Response{OK: false, Error: err.Error()}
		}
		if d.auditLog != nil {
			_, _ = d.auditLog.Append("ban", "apply", "ipc", req.Ban.Target.String(), map[string]any{"reason": req.Ban.Reason})
		}
		return ipc.Response{OK: true}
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
		if err := d.safeDrv.ApplyBatch(ctx, nil, []netip.Prefix{p}); err != nil {
			return ipc.Response{OK: false, Error: err.Error()}
		}
		if d.auditLog != nil {
			_, _ = d.auditLog.Append("ban", "remove", "ipc", p.String(), nil)
		}
		return ipc.Response{OK: true}
	case "confirm_policy":
		if err := d.ConfirmPolicy(req.Target); err != nil {
			return ipc.Response{OK: false, Error: err.Error()}
		}
		return ipc.Response{OK: true}
	case "status":
		return ipc.Response{OK: true, Data: map[string]any{
			"mode":         d.eff.Policy.Mode,
			"dry_run":      d.eff.Policy.DryRun,
			"ring_len":     d.ring.Len(),
			"ring_dropped": d.ring.Dropped(),
			"tracked_ips":  d.correlator.TrackedCount(),
			"top_threats":  d.correlator.ExportTop(time.Now().UTC(), 10),
			"rejected":     d.safeDrv.RejectedCount(),
			"pending":      d.store.Get().PendingConfirm,
		}}
	default:
		return ipc.Response{OK: false, Error: fmt.Sprintf("unknown op %q", req.Op)}
	}
}
