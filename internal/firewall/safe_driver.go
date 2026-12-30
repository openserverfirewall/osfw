package firewall

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync/atomic"

	"github.com/openserverfirewall/osfw/internal/whitelist"
	"github.com/openserverfirewall/osfw/pkg/protocol"
)

// SafeDriver wraps any Driver to enforce WhitelistGuard, FailClosed, and DryRun unconditionally.
type SafeDriver struct {
	inner    Driver
	guard    *whitelist.Guard
	dryRun   atomic.Bool
	rejected atomic.Uint64
}

// NewSafeDriver wraps inner with the mandatory zero-tolerance whitelist gate.
func NewSafeDriver(inner Driver, guard *whitelist.Guard, dryRun bool) *SafeDriver {
	s := &SafeDriver{
		inner: inner,
		guard: guard,
	}
	s.dryRun.Store(dryRun)
	return s
}

func (s *SafeDriver) Name() string                         { return "safe(" + s.inner.Name() + ")" }
func (s *SafeDriver) EnsureReady(ctx context.Context) error { return s.inner.EnsureReady(ctx) }
func (s *SafeDriver) HealthCheck(ctx context.Context) error { return s.inner.HealthCheck(ctx) }
func (s *SafeDriver) RejectedCount() uint64                 { return s.rejected.Load() }
func (s *SafeDriver) SetDryRun(v bool)                      { s.dryRun.Store(v) }

func (s *SafeDriver) ListActive(ctx context.Context) ([]protocol.BanRequest, error) {
	return s.inner.ListActive(ctx)
}

func (s *SafeDriver) SyncPolicy(ctx context.Context, policyBytes []byte) error {
	if s.dryRun.Load() {
		return nil
	}
	return s.inner.SyncPolicy(ctx, policyBytes)
}

func (s *SafeDriver) Rollback(ctx context.Context, snapshot []byte) error {
	return s.inner.Rollback(ctx, snapshot)
}

// ApplyBatch atomically validates every ban against WhitelistGuard before touching the inner driver.
func (s *SafeDriver) ApplyBatch(ctx context.Context, add []protocol.BanRequest, remove []netip.Prefix) error {
	if len(add) > 0 && s.guard.FailClosed() {
		s.rejected.Add(uint64(len(add)))
		return errors.New("whitelist guard is in fail-closed state; refusing new bans")
	}

	normalizedAdd := make([]protocol.BanRequest, 0, len(add))
	for _, req := range add {
		n, err := req.Normalize()
		if err != nil {
			s.rejected.Add(1)
			return fmt.Errorf("invalid ban request: %w", err)
		}
		if prot, origin := s.guard.IsProtectedPrefix(n.Target); prot {
			s.rejected.Add(1)
			return fmt.Errorf("refused ban on protected prefix %s (%s)", n.Target, origin)
		}
		normalizedAdd = append(normalizedAdd, n)
	}

	normalizedRemove := make([]netip.Prefix, 0, len(remove))
	for _, p := range remove {
		cp, err := protocol.CanonicalPrefix(p)
		if err != nil {
			return fmt.Errorf("invalid unban prefix: %w", err)
		}
		normalizedRemove = append(normalizedRemove, cp)
	}

	if s.dryRun.Load() {
		return nil
	}
	return s.inner.ApplyBatch(ctx, normalizedAdd, normalizedRemove)
}

// SyncFeedSet atomically validates that zero feed CIDRs overlap any WhitelistGuard entry.
func (s *SafeDriver) SyncFeedSet(ctx context.Context, feedName string, cidrs []netip.Prefix) error {
	if s.guard.FailClosed() {
		s.rejected.Add(uint64(len(cidrs)))
		return errors.New("whitelist guard is in fail-closed state; refusing feed sync")
	}
	canon := make([]netip.Prefix, 0, len(cidrs))
	for _, p := range cidrs {
		cp, err := protocol.CanonicalPrefix(p)
		if err != nil {
			s.rejected.Add(1)
			return fmt.Errorf("feed %q invalid prefix %v: %w", feedName, p, err)
		}
		if prot, origin := s.guard.IsProtectedPrefix(cp); prot {
			s.rejected.Add(1)
			return fmt.Errorf("feed %q rejected atomically: overlaps protected prefix %s (%s)", feedName, cp, origin)
		}
		canon = append(canon, cp)
	}
	if s.dryRun.Load() {
		return nil
	}
	return s.inner.SyncFeedSet(ctx, feedName, canon)
}
