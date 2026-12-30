package detect

import (
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/openserverfirewall/osfw/internal/updater"
)

// Config tunes brute-force rate-window detection.
type Config struct {
	RateThreshold int
	RateWindow    time.Duration
}

type rateKey struct {
	ip      netip.Addr
	service string
}

// Engine evaluates lines against hot-swappable RE2 feed rules and per-IP/service rate windows.
type Engine struct {
	mu      sync.RWMutex
	cfg     Config
	rules   []updater.CompiledRule
	windows map[rateKey][]time.Time
}

func NewEngine(cfg Config) *Engine {
	if cfg.RateThreshold <= 0 {
		cfg.RateThreshold = 5
	}
	if cfg.RateWindow <= 0 {
		cfg.RateWindow = 5 * time.Minute
	}
	return &Engine{
		cfg:     cfg,
		windows: make(map[rateKey][]time.Time),
	}
}

// SetFeedRules atomically swaps compiled RE2 rules from verified Channel 1 feeds.
func (e *Engine) SetFeedRules(rules []updater.CompiledRule) {
	cp := make([]updater.CompiledRule, len(rules))
	copy(cp, rules)
	e.mu.Lock()
	e.rules = cp
	e.mu.Unlock()
}

// MatchLine returns (severity, ruleID, true) on the first matching feed rule for service.
func (e *Engine) MatchLine(service, line string) (int, string, bool) {
	svc := strings.ToLower(strings.TrimSpace(service))
	e.mu.RLock()
	rules := e.rules
	e.mu.RUnlock()

	for _, cr := range rules {
		if cr.Rule.Service != "" && !strings.EqualFold(cr.Rule.Service, svc) {
			continue
		}
		if cr.Regexp.MatchString(line) {
			return cr.Rule.Severity, cr.Rule.ID, true
		}
	}
	return 0, "", false
}

// CheckRate records a hit for (ip, service) at now and returns true once RateThreshold is reached within RateWindow.
func (e *Engine) CheckRate(ip netip.Addr, service string, now time.Time) bool {
	if !ip.IsValid() {
		return false
	}
	key := rateKey{ip: ip.Unmap(), service: strings.ToLower(strings.TrimSpace(service))}
	cutoff := now.Add(-e.cfg.RateWindow)

	e.mu.Lock()
	defer e.mu.Unlock()
	hits := e.windows[key]
	kept := hits[:0]
	for _, ts := range hits {
		if !ts.Before(cutoff) {
			kept = append(kept, ts)
		}
	}
	kept = append(kept, now)
	e.windows[key] = kept
	return len(kept) >= e.cfg.RateThreshold
}

// Prune removes stale rate-window keys to keep RSS bounded under sustained scans.
func (e *Engine) Prune(now time.Time) {
	cutoff := now.Add(-e.cfg.RateWindow)
	e.mu.Lock()
	defer e.mu.Unlock()
	for k, hits := range e.windows {
		kept := hits[:0]
		for _, ts := range hits {
			if !ts.Before(cutoff) {
				kept = append(kept, ts)
			}
		}
		if len(kept) == 0 {
			delete(e.windows, k)
		} else {
			e.windows[k] = kept
		}
	}
}
