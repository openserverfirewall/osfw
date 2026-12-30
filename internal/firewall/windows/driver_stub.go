//go:build !windows

package winfw

import (
	"context"
	"errors"
	"net/netip"

	"github.com/openserverfirewall/osfw/internal/firewall"
	"github.com/openserverfirewall/osfw/pkg/protocol"
)

type CmdRunner func(ctx context.Context, bin string, args ...string) (string, error)

type stubWinDriver struct{}

func NewWindowsDriver(CmdRunner) firewall.Driver { return &stubWinDriver{} }
func (*stubWinDriver) Name() string              { return "windows_netfw-stub" }
func (*stubWinDriver) EnsureReady(context.Context) error {
	return errors.New("windows firewall driver is only available on Windows")
}
func (*stubWinDriver) ApplyBatch(context.Context, []protocol.BanRequest, []netip.Prefix) error {
	return errors.New("windows firewall driver is only available on Windows")
}
func (*stubWinDriver) SyncFeedSet(context.Context, string, []netip.Prefix) error {
	return errors.New("windows firewall driver is only available on Windows")
}
func (*stubWinDriver) SyncPolicy(context.Context, []byte) error {
	return errors.New("windows firewall driver is only available on Windows")
}
func (*stubWinDriver) ListActive(context.Context) ([]protocol.BanRequest, error) {
	return nil, errors.New("windows firewall driver is only available on Windows")
}
func (*stubWinDriver) HealthCheck(context.Context) error {
	return errors.New("windows firewall driver is only available on Windows")
}
func (*stubWinDriver) Rollback(context.Context, []byte) error {
	return errors.New("windows firewall driver is only available on Windows")
}
