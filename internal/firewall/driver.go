package firewall

import (
	"context"
	"net/netip"

	"github.com/openserverfirewall/osfw/pkg/protocol"
)

// Driver is the OS-specific firewall enforcement contract (Linux nftables/CSF/K8s, Windows WFP).
type Driver interface {
	Name() string
	EnsureReady(ctx context.Context) error
	ApplyBatch(ctx context.Context, add []protocol.BanRequest, remove []netip.Prefix) error
	SyncFeedSet(ctx context.Context, feedName string, cidrs []netip.Prefix) error
	SyncPolicy(ctx context.Context, policyBytes []byte) error
	ListActive(ctx context.Context) ([]protocol.BanRequest, error)
	HealthCheck(ctx context.Context) error
	Rollback(ctx context.Context, snapshot []byte) error
}
