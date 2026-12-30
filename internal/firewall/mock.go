package firewall

import (
	"context"
	"net/netip"
	"sync"

	"github.com/openserverfirewall/osfw/pkg/protocol"
)

// MockDriver is a thread-safe in-memory Driver used by unit and integration tests.
type MockDriver struct {
	mu          sync.Mutex
	active      map[netip.Prefix]protocol.BanRequest
	Feeds       map[string][]netip.Prefix
	LastPolicy  []byte
	ApplyCalls  int
	HealthError error
}

func NewMockDriver() *MockDriver {
	return &MockDriver{
		active: make(map[netip.Prefix]protocol.BanRequest),
		Feeds:  make(map[string][]netip.Prefix),
	}
}

func (m *MockDriver) Name() string                      { return "mock" }
func (m *MockDriver) EnsureReady(context.Context) error { return nil }
func (m *MockDriver) HealthCheck(context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.HealthError
}

func (m *MockDriver) ApplyBatch(_ context.Context, add []protocol.BanRequest, remove []netip.Prefix) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ApplyCalls++
	for _, r := range add {
		m.active[r.Target] = r
	}
	for _, p := range remove {
		delete(m.active, p)
	}
	return nil
}

func (m *MockDriver) SyncFeedSet(_ context.Context, feedName string, cidrs []netip.Prefix) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := make([]netip.Prefix, len(cidrs))
	copy(cp, cidrs)
	m.Feeds[feedName] = cp
	return nil
}

func (m *MockDriver) SyncPolicy(_ context.Context, policyBytes []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.LastPolicy = append([]byte(nil), policyBytes...)
	return nil
}

func (m *MockDriver) ListActive(_ context.Context) ([]protocol.BanRequest, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]protocol.BanRequest, 0, len(m.active))
	for _, r := range m.active {
		out = append(out, r)
	}
	return out, nil
}

func (m *MockDriver) Rollback(_ context.Context, snapshot []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.LastPolicy = append([]byte(nil), snapshot...)
	return nil
}
