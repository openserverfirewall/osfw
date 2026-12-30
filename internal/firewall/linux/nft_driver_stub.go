//go:build !linux

package linuxfw

import (
	"context"
	"errors"
	"net/netip"

	"github.com/openserverfirewall/osfw/internal/firewall"
	"github.com/openserverfirewall/osfw/pkg/protocol"
)

type stubNftDriver struct{ mode string }

func NewNftDriver(_, mode string, _ bool) firewall.Driver { return &stubNftDriver{mode: mode} }
func (s *stubNftDriver) Name() string                      { return "nftables-stub(" + s.mode + ")" }
func (s *stubNftDriver) EnsureReady(context.Context) error {
	return errors.New("nftables driver is only available on Linux")
}
func (s *stubNftDriver) ApplyBatch(context.Context, []protocol.BanRequest, []netip.Prefix) error {
	return errors.New("nftables driver is only available on Linux")
}
func (s *stubNftDriver) SyncFeedSet(context.Context, string, []netip.Prefix) error {
	return errors.New("nftables driver is only available on Linux")
}
func (s *stubNftDriver) SyncPolicy(context.Context, []byte) error {
	return errors.New("nftables driver is only available on Linux")
}
func (s *stubNftDriver) ListActive(context.Context) ([]protocol.BanRequest, error) {
	return nil, errors.New("nftables driver is only available on Linux")
}
func (s *stubNftDriver) HealthCheck(context.Context) error {
	return errors.New("nftables driver is only available on Linux")
}
func (s *stubNftDriver) Rollback(context.Context, []byte) error {
	return errors.New("nftables driver is only available on Linux")
}
