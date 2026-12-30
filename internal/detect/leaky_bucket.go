package detect

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/openserverfirewall/osfw/pkg/protocol"
)

// Scenario defines a CrowdSec-style leaky-bucket rule (pure data, safe for signed feed updates).
type Scenario struct {
	ID       string        `json:"id" yaml:"id"`
	Service  string        `json:"service" yaml:"service"`
	Filter   string        `json:"filter" yaml:"filter"`     // matches EventType (empty = any)
	GroupBy  string        `json:"group_by" yaml:"group_by"` // "ip" | "ip+ja4"
	Capacity int           `json:"capacity" yaml:"capacity"`
	LeakRate time.Duration `json:"leak_rate" yaml:"leak_rate"`
	Severity int           `json:"severity" yaml:"severity"`
}

type bucketKey struct {
	scenario string
	group    string
}

type bucketState struct {
	level    float64
	lastTick time.Time
}

// LeakyBucketEngine tracks bounded burst/sustained event velocities across scenarios.
type LeakyBucketEngine struct {
	mu         sync.Mutex
	scenarios  []Scenario
	maxBuckets int
	buckets    map[bucketKey]*bucketState
}

func NewLeakyBucketEngine(scenarios []Scenario, maxBuckets int) (*LeakyBucketEngine, error) {
	if maxBuckets <= 0 {
		maxBuckets = 50000
	}
	cp := make([]Scenario, 0, len(scenarios))
	for _, s := range scenarios {
		if strings.TrimSpace(s.ID) == "" || s.Capacity <= 0 || s.LeakRate <= 0 {
			return nil, fmt.Errorf("invalid scenario %q: id, capacity > 0, and leak_rate > 0 required", s.ID)
		}
		if s.GroupBy == "" {
			s.GroupBy = "ip"
		}
		cp = append(cp, s)
	}
	return &LeakyBucketEngine{
		scenarios:  cp,
		maxBuckets: maxBuckets,
		buckets:    make(map[bucketKey]*bucketState),
	}, nil
}

// Eval pours ev into matching leaky buckets, returning the highest-severity overflow across all matching scenarios.
func (e *LeakyBucketEngine) Eval(ev protocol.SecurityEvent, now time.Time) (bool, string, int) {
	if !ev.SourceIP.IsValid() {
		return false, "", 0
	}
	e.mu.Lock()
	defer e.mu.Unlock()

	overflowed := false
	bestID := ""
	bestSev := 0
	for _, s := range e.scenarios {
		if s.Service != "" && !strings.EqualFold(s.Service, ev.Service) {
			continue
		}
		if s.Filter != "" && !strings.EqualFold(s.Filter, ev.EventType) {
			continue
		}
		grp := ev.SourceIP.Unmap().String()
		if s.GroupBy == "ip+ja4" {
			ja4 := ""
			if ev.Fields != nil {
				ja4 = ev.Fields["ja4"]
			}
			if ja4 == "" {
				continue
			}
			grp += "|" + ja4
		}
		k := bucketKey{scenario: s.ID, group: grp}
		st, ok := e.buckets[k]
		if !ok {
			if len(e.buckets) >= e.maxBuckets {
				e.pruneLocked(now)
			}
			st = &bucketState{level: 0, lastTick: now}
			e.buckets[k] = st
		} else {
			elapsed := now.Sub(st.lastTick)
			if elapsed >= s.LeakRate {
				leaked := math.Floor(elapsed.Seconds() / s.LeakRate.Seconds())
				st.level -= leaked
				if st.level <= 0 {
					st.level = 0
					st.lastTick = now
				} else {
					st.lastTick = st.lastTick.Add(time.Duration(leaked) * s.LeakRate)
				}
			}
		}
		st.level += 1.0
		if st.level >= float64(s.Capacity) {
			st.level = 0 // reset after emitting overflow event
			if !overflowed || s.Severity > bestSev {
				overflowed = true
				bestID = s.ID
				bestSev = s.Severity
			}
		}
	}
	return overflowed, bestID, bestSev
}

// Prune drops emptied buckets and caps map size at maxBuckets.
func (e *LeakyBucketEngine) Prune(now time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.pruneLocked(now)
}

func (e *LeakyBucketEngine) pruneLocked(now time.Time) {
	rateByID := make(map[string]time.Duration, len(e.scenarios))
	for _, s := range e.scenarios {
		rateByID[s.ID] = s.LeakRate
	}
	for k, st := range e.buckets {
		if rate := rateByID[k.scenario]; rate > 0 {
			elapsed := now.Sub(st.lastTick)
			if elapsed >= rate {
				leaked := math.Floor(elapsed.Seconds() / rate.Seconds())
				st.level -= leaked
				if st.level <= 0 {
					st.level = 0
					st.lastTick = now
				}
			}
		}
		if st.level <= 0.01 && now.Sub(st.lastTick) > 5*time.Minute {
			delete(e.buckets, k)
		}
	}
	if len(e.buckets) < e.maxBuckets {
		return
	}
	type item struct {
		k    bucketKey
		seen time.Time
	}
	items := make([]item, 0, len(e.buckets))
	for k, st := range e.buckets {
		items = append(items, item{k: k, seen: st.lastTick})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].seen.Before(items[j].seen) })
	targetEvict := len(items) - e.maxBuckets + (e.maxBuckets / 10)
	if targetEvict < 1 {
		targetEvict = 1
	}
	for i := 0; i < targetEvict && i < len(items); i++ {
		delete(e.buckets, items[i].k)
	}
}
