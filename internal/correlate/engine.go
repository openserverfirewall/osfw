package correlate

import (
	"fmt"
	"math"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/openserverfirewall/osfw/internal/whitelist"
	"github.com/openserverfirewall/osfw/pkg/protocol"
)

// Config configures cross-layer scoring, decay, subnet handling, and memory caps.
type Config struct {
	HalfLife         time.Duration
	TempBanThreshold float64
	PermBanThreshold float64
	TempBanTTL       time.Duration
	SubnetAutoBan    bool
	SubnetThreshold  float64
	Direction        protocol.Direction
	MaxTrackedIPs    int
}

// Decision is the correlation output for an ingested SecurityEvent.
type Decision struct {
	Action  string // "none" | "temp_ban" | "perm_ban"
	Request *protocol.BanRequest
	Score   float64
	Layers  int
}

// IPSummary summarizes an active tracked IP for CLI/IPC/API status queries.
type IPSummary struct {
	IP         netip.Addr `json:"ip"`
	Score      float64    `json:"score"`
	Layers     []string   `json:"layers"`
	Recidivism int        `json:"recidivism"`
	LastAction string     `json:"last_action"`
}

// IPExplanation breaks down every correlation factor and whitelist status for an IP.
type IPExplanation struct {
	IP              netip.Addr   `json:"ip"`
	Tracked         bool         `json:"tracked"`
	Protected       bool         `json:"protected"`
	ProtectedOrigin string       `json:"protected_origin,omitempty"`
	DecayedBase     float64      `json:"decayed_base"`
	Layers          []string     `json:"layers,omitempty"`
	Multiplier      float64      `json:"multiplier"`
	Subnet          netip.Prefix `json:"subnet"`
	SubnetScore     float64      `json:"subnet_score"`
	SubnetIPs       int          `json:"subnet_ips"`
	Recidivism      int          `json:"recidivism"`
	EffectiveScore  float64      `json:"effective_score"`
	TempThreshold   float64      `json:"temp_threshold"`
	PermThreshold   float64      `json:"perm_threshold"`
	LastAction      string       `json:"last_action"`
}

// Explain returns a full breakdown of how addr is currently scored and protected.
func (e *Engine) Explain(addr netip.Addr, now time.Time) IPExplanation {
	u := addr.Unmap()
	exp := IPExplanation{
		IP:            u,
		Multiplier:    1.0,
		Subnet:        subnetPrefix(u),
		TempThreshold: e.cfg.TempBanThreshold,
		PermThreshold: e.cfg.PermBanThreshold,
		LastAction:    "none",
	}
	if e.guard != nil {
		exp.Protected, exp.ProtectedOrigin = e.guard.IsProtectedAddr(u)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if sub, ok := e.subnets[exp.Subnet]; ok {
		exp.SubnetScore = decayScore(sub.score, now.Sub(sub.lastSeen), e.cfg.HalfLife)
		exp.SubnetIPs = len(sub.ips)
	}
	st, ok := e.ips[u]
	if !ok {
		return exp
	}
	exp.Tracked = true
	exp.DecayedBase = decayScore(st.baseScore, now.Sub(st.lastSeen), e.cfg.HalfLife)
	layerCutoff := now.Add(-2 * e.cfg.HalfLife)
	for l, ts := range st.layers {
		if !ts.Before(layerCutoff) {
			exp.Layers = append(exp.Layers, l)
		}
	}
	sort.Strings(exp.Layers)
	exp.Multiplier = Multiplier(len(exp.Layers))
	exp.Recidivism = st.recidivism
	exp.LastAction = st.lastAction
	score := exp.DecayedBase * exp.Multiplier
	if !e.cfg.SubnetAutoBan && exp.SubnetScore >= e.cfg.SubnetThreshold && exp.SubnetIPs >= 3 {
		score += 20.0
	}
	exp.EffectiveScore = score + float64(exp.Recidivism)*15.0
	return exp
}

type ipState struct {
	baseScore  float64
	lastSeen   time.Time
	layers     map[string]time.Time
	recidivism int
	lastAction string
}

// Engine tracks per-IP and per-subnet (/24 & /64) threats with exponential decay.
type Engine struct {
	mu      sync.Mutex
	cfg     Config
	guard   *whitelist.Guard
	ips     map[netip.Addr]*ipState
	subnets map[netip.Prefix]*subnetState
}

func New(cfg Config, guard *whitelist.Guard) *Engine {
	if cfg.HalfLife <= 0 {
		cfg.HalfLife = 30 * time.Minute
	}
	if cfg.TempBanThreshold <= 0 {
		cfg.TempBanThreshold = 70
	}
	if cfg.PermBanThreshold <= cfg.TempBanThreshold {
		cfg.PermBanThreshold = 95
	}
	if cfg.TempBanTTL <= 0 {
		cfg.TempBanTTL = time.Hour
	}
	if cfg.SubnetThreshold <= 0 {
		cfg.SubnetThreshold = 100
	}
	if !cfg.Direction.Valid() {
		cfg.Direction = protocol.DirectionBoth
	}
	if cfg.MaxTrackedIPs <= 0 {
		cfg.MaxTrackedIPs = 50000
	}
	return &Engine{
		cfg:     cfg,
		guard:   guard,
		ips:     make(map[netip.Addr]*ipState),
		subnets: make(map[netip.Prefix]*subnetState),
	}
}

// Multiplier computes the exponential cross-layer escalation factor M(L) = 1 + 0.6*(L-1)^1.25.
func Multiplier(distinctLayers int) float64 {
	if distinctLayers <= 1 {
		return 1.0
	}
	return 1.0 + 0.6*math.Pow(float64(distinctLayers-1), 1.25)
}

// Process evaluates ev against per-IP and subnet threat state, never emitting bans for whitelisted IPs.
func (e *Engine) Process(ev protocol.SecurityEvent, now time.Time) Decision {
	if !ev.SourceIP.IsValid() {
		return Decision{Action: "none"}
	}
	addr := ev.SourceIP.Unmap()
	if e.guard != nil {
		if prot, _ := e.guard.IsProtectedAddr(addr); prot {
			return Decision{Action: "none"}
		}
	}
	layer := strings.ToLower(strings.TrimSpace(ev.Service))
	if layer == "" {
		layer = "generic"
	}
	weight := float64(ev.Severity)
	if weight <= 0 {
		weight = 10
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	st, ok := e.ips[addr]
	if !ok {
		st = &ipState{layers: make(map[string]time.Time), lastSeen: now, lastAction: "none"}
		e.ips[addr] = st
	} else {
		st.baseScore = decayScore(st.baseScore, now.Sub(st.lastSeen), e.cfg.HalfLife)
		st.lastSeen = now
	}
	st.baseScore += weight
	st.layers[layer] = now

	// Prune stale layers older than 2 half-lives.
	layerCutoff := now.Add(-2 * e.cfg.HalfLife)
	for l, ts := range st.layers {
		if ts.Before(layerCutoff) {
			delete(st.layers, l)
		}
	}
	layerCount := len(st.layers)

	// Update subnet tracker (/24 or /64).
	subPref := subnetPrefix(addr)
	sub, ok := e.subnets[subPref]
	if !ok {
		sub = &subnetState{ips: make(map[netip.Addr]struct{}), lastSeen: now}
		e.subnets[subPref] = sub
	} else {
		sub.score = decayScore(sub.score, now.Sub(sub.lastSeen), e.cfg.HalfLife)
		sub.lastSeen = now
	}
	sub.score += weight
	sub.ips[addr] = struct{}{}

	score := st.baseScore * Multiplier(layerCount)
	// When subnet_auto_ban is false (default), distributed spray amplifies individual IP score only.
	if !e.cfg.SubnetAutoBan && sub.score >= e.cfg.SubnetThreshold && len(sub.ips) >= 3 {
		score += 20.0
	}

	// Optional CIDR auto-ban (explicitly opt-in via subnet_auto_ban: true).
	if e.cfg.SubnetAutoBan && !sub.banned && sub.score >= e.cfg.SubnetThreshold && len(sub.ips) >= 3 {
		if e.guard == nil {
			sub.banned = true
			return Decision{
				Action: "temp_ban",
				Score:  sub.score,
				Layers: layerCount,
				Request: &protocol.BanRequest{
					Target:    subPref,
					Direction: e.cfg.Direction,
					Duration:  e.cfg.TempBanTTL,
					Reason:    fmt.Sprintf("subnet spray (%d IPs, score %.1f)", len(sub.ips), sub.score),
					Source:    "correlate:subnet",
					CreatedAt: now,
				},
			}
		}
		if prot, _ := e.guard.IsProtectedPrefix(subPref); !prot {
			sub.banned = true
			return Decision{
				Action: "temp_ban",
				Score:  sub.score,
				Layers: layerCount,
				Request: &protocol.BanRequest{
					Target:    subPref,
					Direction: e.cfg.Direction,
					Duration:  e.cfg.TempBanTTL,
					Reason:    fmt.Sprintf("subnet spray (%d IPs, score %.1f)", len(sub.ips), sub.score),
					Source:    "correlate:subnet",
					CreatedAt: now,
				},
			}
		}
	}

	effective := score + float64(st.recidivism)*15.0
	target := netip.PrefixFrom(addr, addr.BitLen())

	if effective >= e.cfg.PermBanThreshold || (st.lastAction == "temp_ban" && effective >= e.cfg.TempBanThreshold) {
		st.recidivism++
		st.lastAction = "perm_ban"
		return Decision{
			Action: "perm_ban",
			Score:  effective,
			Layers: layerCount,
			Request: &protocol.BanRequest{
				Target:    target,
				Direction: e.cfg.Direction,
				Duration:  0,
				Reason:    fmt.Sprintf("cross-layer threat (layers=%d, score=%.1f)", layerCount, effective),
				Source:    "correlate",
				CreatedAt: now,
			},
		}
	}
	if effective >= e.cfg.TempBanThreshold {
		st.recidivism++
		st.lastAction = "temp_ban"
		return Decision{
			Action: "temp_ban",
			Score:  effective,
			Layers: layerCount,
			Request: &protocol.BanRequest{
				Target:    target,
				Direction: e.cfg.Direction,
				Duration:  e.cfg.TempBanTTL,
				Reason:    fmt.Sprintf("cross-layer threat (layers=%d, score=%.1f)", layerCount, effective),
				Source:    "correlate",
				CreatedAt: now,
			},
		}
	}
	return Decision{Action: "none", Score: effective, Layers: layerCount}
}

// ScoreOf returns the decayed base score of addr at now.
func (e *Engine) ScoreOf(addr netip.Addr, now time.Time) float64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	st, ok := e.ips[addr.Unmap()]
	if !ok {
		return 0
	}
	return decayScore(st.baseScore, now.Sub(st.lastSeen), e.cfg.HalfLife)
}

func (e *Engine) TrackedCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.ips)
}

// Prune drops expired entries and enforces MaxTrackedIPs by evicting lowest-score/oldest records.
func (e *Engine) Prune(now time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for ip, st := range e.ips {
		if decayScore(st.baseScore, now.Sub(st.lastSeen), e.cfg.HalfLife) < 0.5 && st.recidivism == 0 {
			delete(e.ips, ip)
		}
	}
	for pref, sub := range e.subnets {
		if decayScore(sub.score, now.Sub(sub.lastSeen), e.cfg.HalfLife) < 0.5 {
			delete(e.subnets, pref)
		}
	}
	if len(e.ips) <= e.cfg.MaxTrackedIPs {
		return
	}
	type cand struct {
		ip    netip.Addr
		score float64
		seen  time.Time
	}
	cands := make([]cand, 0, len(e.ips))
	for ip, st := range e.ips {
		cands = append(cands, cand{
			ip:    ip,
			score: decayScore(st.baseScore, now.Sub(st.lastSeen), e.cfg.HalfLife),
			seen:  st.lastSeen,
		})
	}
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].score != cands[j].score {
			return cands[i].score < cands[j].score
		}
		return cands[i].seen.Before(cands[j].seen)
	})
	excess := len(e.ips) - e.cfg.MaxTrackedIPs
	for i := 0; i < excess; i++ {
		delete(e.ips, cands[i].ip)
	}
}

// ExportTop returns the highest-scoring active tracked IPs up to limit.
func (e *Engine) ExportTop(now time.Time, limit int) []IPSummary {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]IPSummary, 0, len(e.ips))
	for ip, st := range e.ips {
		layers := make([]string, 0, len(st.layers))
		for l := range st.layers {
			layers = append(layers, l)
		}
		sort.Strings(layers)
		out = append(out, IPSummary{
			IP:         ip,
			Score:      decayScore(st.baseScore, now.Sub(st.lastSeen), e.cfg.HalfLife) * Multiplier(len(st.layers)),
			Layers:     layers,
			Recidivism: st.recidivism,
			LastAction: st.lastAction,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Score > out[j].Score })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}
