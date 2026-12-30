package jails

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// ImportReport describes the result of migrating a Fail2Ban `jail.local` / `jail.conf` directory.
type ImportReport struct {
	Jails        []Jail   `json:"jails"`
	ManualReview []string `json:"manual_review,omitempty"`
}

func parseF2BDuration(raw string) string {
	s := strings.TrimSpace(strings.ToLower(raw))
	if s == "" {
		return ""
	}
	if s == "-1" {
		return "0s" // permanent ban in Fail2Ban
	}
	// Bare integers in Fail2Ban are seconds.
	if secs, err := strconv.Atoi(s); err == nil && secs >= 0 {
		return (time.Duration(secs) * time.Second).String()
	}
	if d, err := time.ParseDuration(s); err == nil && d >= 0 {
		return d.String()
	}
	// Support Fail2Ban suffixes like `1d`, `2w`.
	if len(s) >= 2 {
		num, err := strconv.Atoi(s[:len(s)-1])
		if err == nil && num >= 0 {
			switch s[len(s)-1] {
			case 'd':
				return (time.Duration(num) * 24 * time.Hour).String()
			case 'w':
				return (time.Duration(num) * 7 * 24 * time.Hour).String()
			}
		}
	}
	return ""
}

// ImportFail2BanDir parses `jail.local` (or `jail.conf` fallback) cleanly into TrustWall Jails.
// Never copies or executes Fail2Ban `action` shell commands.
func ImportFail2BanDir(dir string) (*ImportReport, error) {
	candidates := []string{
		filepath.Join(dir, "jail.local"),
		filepath.Join(dir, "jail.conf"),
	}
	var raw string
	found := false
	for _, p := range candidates {
		b, err := os.ReadFile(p)
		if err == nil {
			raw = string(b)
			found = true
			break
		}
	}
	if !found {
		return nil, fmt.Errorf("no jail.local or jail.conf found in %q", dir)
	}
	return ParseFail2BanINI(raw), nil
}

// ParseFail2BanINI parses Fail2Ban INI sections into structured Jails (safe data-only).
func ParseFail2BanINI(content string) *ImportReport {
	defaults := Jail{
		MaxRetry:         5,
		FindTime:         "10m",
		BanTime:          "1h",
		BanTimeIncrement: false,
		BanTimeFactor:    2.0,
		MaxBanTime:       "168h",
	}
	byName := make(map[string]*Jail)
	var order []string
	var manual []string
	section := ""

	applyKV := func(target *Jail, k, v string) {
		switch k {
		case "enabled":
			target.Enabled = v == "true" || v == "1" || v == "yes"
		case "maxretry":
			if n, err := strconv.Atoi(v); err == nil && n > 0 {
				target.MaxRetry = n
			}
		case "findtime":
			if d := parseF2BDuration(v); d != "" {
				target.FindTime = d
			}
		case "bantime":
			if d := parseF2BDuration(v); d != "" {
				target.BanTime = d
			}
		case "bantime.increment":
			target.BanTimeIncrement = v == "true" || v == "1" || v == "yes"
		case "bantime.factor":
			if f, err := strconv.ParseFloat(v, 64); err == nil && f > 1 {
				target.BanTimeFactor = f
			}
		case "bantime.maxtime":
			if d := parseF2BDuration(v); d != "" {
				target.MaxBanTime = d
			}
		case "logpath":
			target.LogPaths = strings.Fields(v)
		case "ignoreip":
			manual = append(manual, fmt.Sprintf("[%s] ignoreip=%s -> add to whitelist.static_cidrs/ips", section, v))
		case "action", "banaction":
			manual = append(manual, fmt.Sprintf("[%s] %s=%s skipped (TrustWall uses native drivers, no shell actions)", section, k, v))
		}
	}

	// Map known built-in filter regexes by Fail2Ban jail name.
	knownRegex := make(map[string]string)
	for _, dj := range DefaultJails() {
		knownRegex[dj.Name] = dj.FilterRegex
	}

	for _, line := range strings.Split(content, "\n") {
		trim := strings.TrimSpace(strings.TrimPrefix(line, "\ufeff"))
		if trim == "" || strings.HasPrefix(trim, "#") || strings.HasPrefix(trim, ";") {
			continue
		}
		if strings.HasPrefix(trim, "[") && strings.HasSuffix(trim, "]") {
			section = strings.ToLower(strings.TrimSpace(trim[1 : len(trim)-1]))
			if section != "default" && byName[section] == nil {
				cp := defaults
				cp.Name = section
				cp.FilterRegex = knownRegex[section]
				byName[section] = &cp
				order = append(order, section)
			}
			continue
		}
		eq := strings.IndexByte(trim, '=')
		if eq <= 0 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(trim[:eq]))
		v := strings.TrimSpace(trim[eq+1:])
		if section == "default" {
			applyKV(&defaults, k, v)
		} else if section != "" && byName[section] != nil {
			applyKV(byName[section], k, v)
		}
	}

	rep := &ImportReport{ManualReview: manual}
	for _, name := range order {
		j := *byName[name]
		if j.FilterRegex == "" && j.Enabled {
			rep.ManualReview = append(rep.ManualReview, fmt.Sprintf("[%s] custom filter_regex required before enabling", name))
		}
		rep.Jails = append(rep.Jails, j)
	}
	return rep
}
