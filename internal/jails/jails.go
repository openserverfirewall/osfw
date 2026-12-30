package jails

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// Jail defines a declarative Fail2Ban-style protection jail with progressive bantime backoff.
// Pure data (RE2 linear-time regex only; never executes shell commands).
type Jail struct {
	Name             string   `yaml:"name" json:"name"`
	Enabled          bool     `yaml:"enabled" json:"enabled"`
	LogPaths         []string `yaml:"log_paths" json:"log_paths"`
	FilterRegex      string   `yaml:"filter_regex" json:"filter_regex"` // must contain 1 capture group for IP
	MaxRetry         int      `yaml:"max_retry" json:"max_retry"`
	FindTime         string   `yaml:"find_time" json:"find_time"`                 // e.g. "10m"
	BanTime          string   `yaml:"ban_time" json:"ban_time"`                   // e.g. "1h"
	BanTimeIncrement bool     `yaml:"ban_time_increment" json:"ban_time_increment"` // progressive exponential backoff
	BanTimeFactor    float64  `yaml:"ban_time_factor,omitempty" json:"ban_time_factor,omitempty"`
	MaxBanTime       string   `yaml:"max_ban_time,omitempty" json:"max_ban_time,omitempty"` // e.g. "168h" (7d)
}

// Decision is returned by Engine.ProcessLine when a jail triggers a ban.
type Decision struct {
	Jail     string        `json:"jail"`
	IP       netip.Addr    `json:"ip"`
	Hits     int           `json:"hits"`
	Duration time.Duration `json:"duration"`
	BanCount int           `json:"ban_count"`
}

type compiledJail struct {
	def      Jail
	re       *regexp.Regexp
	findTime time.Duration
	banTime  time.Duration
	maxBan   time.Duration
	factor   float64
}

type ipHist struct {
	hits     []time.Time
	banCount int
}

// DefaultJails returns ready-to-use Fail2Ban-compatible baseline jails.
func DefaultJails() []Jail {
	return []Jail{
		{
			Name: "sshd", Enabled: true,
			LogPaths: []string{"/var/log/auth.log", "/var/log/secure"},
			FilterRegex: `(?i)(?:sshd|sshd-session)\[\d+\]:\s+(?:Failed password|Invalid user).*?from\s+([0-9a-fA-F.:]+)\s+port\s+\d+`,
			MaxRetry: 5, FindTime: "10m", BanTime: "1h", BanTimeIncrement: true, BanTimeFactor: 2.0, MaxBanTime: "168h",
		},
		{
			Name: "nginx-http-auth", Enabled: true,
			LogPaths: []string{"/var/log/nginx/error.log"},
			FilterRegex: `(?i)user\s+"[^"]*"\s+(?:was not found|password mismatch).*client:\s*([0-9a-fA-F.:]+)`,
			MaxRetry: 5, FindTime: "10m", BanTime: "1h", BanTimeIncrement: true, BanTimeFactor: 2.0, MaxBanTime: "168h",
		},
		{
			Name: "wp-login", Enabled: true,
			LogPaths: []string{"/var/log/nginx/access.log", "/var/log/apache2/access.log"},
			FilterRegex: `^([0-9a-fA-F.:]+)\s+\S+\s+\S+\s+\[[^\]]+\]\s+"POST\s+/wp-login\.php[^"]*"\s+(?:200|401|403)`,
			MaxRetry: 8, FindTime: "5m", BanTime: "1h", BanTimeIncrement: true, BanTimeFactor: 2.0, MaxBanTime: "72h",
		},
		{
			Name: "dovecot", Enabled: true,
			LogPaths: []string{"/var/log/mail.log", "/var/log/maillog"},
			FilterRegex: `(?i)dovecot.*(?:auth failed|Aborted login).*rip=([0-9a-fA-F.:]+)`,
			MaxRetry: 6, FindTime: "10m", BanTime: "1h", BanTimeIncrement: true, BanTimeFactor: 2.0, MaxBanTime: "168h",
		},
		{
			Name: "postfix-sasl", Enabled: true,
			LogPaths: []string{"/var/log/mail.log", "/var/log/maillog"},
			FilterRegex: `(?i)postfix/smtpd.*SASL.*authentication failed.*\[([0-9a-fA-F.:]+)\]`,
			MaxRetry: 6, FindTime: "10m", BanTime: "1h", BanTimeIncrement: true, BanTimeFactor: 2.0, MaxBanTime: "168h",
		},
		{
			Name: "modsec-crs", Enabled: true,
			LogPaths: []string{"/var/log/apache2/error.log", "/var/log/nginx/error.log"},
			FilterRegex: `(?i)ModSecurity:.*\[client\s+([0-9a-fA-F.:]+)(?::\d+)?\]`,
			MaxRetry: 3, FindTime: "10m", BanTime: "2h", BanTimeIncrement: true, BanTimeFactor: 2.0, MaxBanTime: "168h",
		},
	}
}

// Engine evaluates log lines against named Fail2Ban-style jails with sliding windows
// and progressive exponential ban durations (`bantime.increment`).
type Engine struct {
	mu    sync.Mutex
	jails map[string]*compiledJail
	state map[string]map[netip.Addr]*ipHist
}

// NewEngine validates and compiles jails into an evaluation engine.
func NewEngine(defs []Jail) (*Engine, error) {
	e := &Engine{
		jails: make(map[string]*compiledJail, len(defs)),
		state: make(map[string]map[netip.Addr]*ipHist, len(defs)),
	}
	for _, j := range defs {
		if !j.Enabled {
			continue
		}
		cj, err := compileJail(j)
		if err != nil {
			return nil, err
		}
		e.jails[j.Name] = cj
		e.state[j.Name] = make(map[netip.Addr]*ipHist)
	}
	return e, nil
}

func compileJail(j Jail) (*compiledJail, error) {
	if strings.TrimSpace(j.Name) == "" || strings.TrimSpace(j.FilterRegex) == "" {
		return nil, errors.New("jail requires non-empty name and filter_regex")
	}
	if j.MaxRetry <= 0 {
		return nil, fmt.Errorf("jail %q max_retry must be positive", j.Name)
	}
	re, err := regexp.Compile(j.FilterRegex)
	if err != nil {
		return nil, fmt.Errorf("jail %q invalid RE2 filter_regex: %w", j.Name, err)
	}
	if re.NumSubexp() < 1 {
		return nil, fmt.Errorf("jail %q filter_regex must contain at least 1 capture group for IP", j.Name)
	}
	if re.MatchString("") {
		return nil, fmt.Errorf("jail %q filter_regex must not match empty string", j.Name)
	}
	ft := 10 * time.Minute
	if j.FindTime != "" {
		d, err := time.ParseDuration(j.FindTime)
		if err != nil || d <= 0 {
			return nil, fmt.Errorf("jail %q invalid find_time %q", j.Name, j.FindTime)
		}
		ft = d
	}
	bt := time.Hour
	if j.BanTime != "" {
		d, err := time.ParseDuration(j.BanTime)
		if err != nil || d < 0 {
			return nil, fmt.Errorf("jail %q invalid ban_time %q", j.Name, j.BanTime)
		}
		bt = d
	}
	mb := 7 * 24 * time.Hour
	if j.MaxBanTime != "" {
		d, err := time.ParseDuration(j.MaxBanTime)
		if err != nil || d < bt {
			return nil, fmt.Errorf("jail %q invalid max_ban_time %q", j.Name, j.MaxBanTime)
		}
		mb = d
	}
	factor := j.BanTimeFactor
	if factor <= 1.0 {
		factor = 2.0
	}
	return &compiledJail{
		def:      j,
		re:       re,
		findTime: ft,
		banTime:  bt,
		maxBan:   mb,
		factor:   factor,
	}, nil
}

// ProgressiveDuration computes Fail2Ban-style `bantime.increment` duration:
// banTime * factor^(banCount-1), capped at maxBan.
func ProgressiveDuration(base, maxBan time.Duration, factor float64, banCount int) time.Duration {
	if base == 0 {
		return 0 // permanent
	}
	if banCount <= 1 {
		return base
	}
	d := float64(base)
	for i := 1; i < banCount; i++ {
		d *= factor
		if d >= float64(maxBan) {
			return maxBan
		}
	}
	return time.Duration(d)
}

// ProcessLine evaluates line against jailName and returns a ban Decision when max_retry is reached.
func (e *Engine) ProcessLine(jailName, line string, now time.Time) (Decision, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	cj, ok := e.jails[jailName]
	if !ok {
		return Decision{}, false
	}
	m := cj.re.FindStringSubmatch(line)
	if len(m) < 2 {
		return Decision{}, false
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(m[1]))
	if err != nil {
		return Decision{}, false
	}
	ip = ip.Unmap()
	if ip.IsLoopback() || ip.IsUnspecified() {
		return Decision{}, false
	}

	jmap := e.state[jailName]
	h := jmap[ip]
	if h == nil {
		h = &ipHist{}
		jmap[ip] = h
	}
	cutoff := now.Add(-cj.findTime)
	kept := h.hits[:0]
	for _, ts := range h.hits {
		if !ts.Before(cutoff) {
			kept = append(kept, ts)
		}
	}
	kept = append(kept, now)
	h.hits = kept

	if len(h.hits) < cj.def.MaxRetry {
		return Decision{}, false
	}
	hitCount := len(h.hits)
	h.hits = nil // reset window after ban
	h.banCount++
	dur := cj.banTime
	if cj.def.BanTimeIncrement {
		dur = ProgressiveDuration(cj.banTime, cj.maxBan, cj.factor, h.banCount)
	}
	return Decision{
		Jail:     jailName,
		IP:       ip,
		Hits:     hitCount,
		Duration: dur,
		BanCount: h.banCount,
	}, true
}

// Names returns sorted enabled jail names.
func (e *Engine) Names() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]string, 0, len(e.jails))
	for k := range e.jails {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
