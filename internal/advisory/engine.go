package advisory

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/snowsoft/trustwall/internal/inventory"
)

const (
	AdvisoryFeedSchema   = "trustwall.advisory.v1"
	DefaultMaxSignatures = 5000
	MaxRuleSeverity      = 100
)

// Finding flags an End-of-Life (EoL) or known-vulnerable service version discovered on the host.
type Finding struct {
	Component string `json:"component"`
	Version   string `json:"version"`
	Binary    string `json:"binary"`
	Severity  string `json:"severity"` // "critical" | "high" | "medium"
	ID        string `json:"id"`
	Summary   string `json:"summary"`
}

// SignatureRule is a pure-data RE2 exploit-attempt signature (no executable code).
type SignatureRule struct {
	ID       string `json:"id"`
	Service  string `json:"service"`
	Pattern  string `json:"pattern"`
	Severity int    `json:"severity"`
}

// CompiledSignature pairs rule metadata with a linear-time Go RE2 regexp.
type CompiledSignature struct {
	ID       string
	Service  string
	Severity int
	Regexp   *regexp.Regexp
}

// AdvisoryFeed is the strict Channel 1 JSON payload for custom CVE/exploit signatures.
type AdvisoryFeed struct {
	Schema     string          `json:"schema"`
	Version    uint64          `json:"version"`
	Signatures []SignatureRule `json:"signatures,omitempty"`
}

// LoadedFeed holds strictly validated, compiled RE2 signatures.
type LoadedFeed struct {
	Version  uint64
	Compiled []CompiledSignature
}

// Engine evaluates host component inventory for EoL/CVE risk and matches modern exploit attempts.
type Engine struct {
	mu   sync.Mutex
	sigs atomic.Pointer[[]CompiledSignature]
}

func defaultSignatures() []SignatureRule {
	return []SignatureRule{
		// CVE-2024-4577: Windows PHP-CGI Best-Fit soft-hyphen injection (`%add` or `%ad-d`).
		{ID: "CVE-2024-4577", Service: "httpd", Pattern: `(?i)(?:%ad|\xad)-?d[+\s]*(?:allow_url_include|auto_prepend_file)`, Severity: 35},
		// CVE-2021-41773 / CVE-2021-42013: Apache path traversal (single & double URL-encoded).
		{ID: "CVE-2021-41773", Service: "httpd", Pattern: `(?i)(?:\.%2e|%2e\.|%2e%2e|%%32%65%%32%65)(?:/|%2f|%5c)+(?:etc/passwd|bin/sh|cgi-bin)`, Severity: 35},
		{ID: "PHPUNIT-RCE", Service: "httpd", Pattern: `(?i)/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin\.php`, Severity: 35},
		{ID: "LOG4SHELL", Service: "httpd", Pattern: `(?i)(?:\$\{|%24%7b)jndi(?::|%3a)(?:ldap|ldaps|rmi|dns|iiop)(?::|%3a)(?://|%2f%2f)`, Severity: 35},
		{ID: "CLOUD-SSRF", Service: "httpd", Pattern: `169\.254\.169\.254/latest/meta-data`, Severity: 35},
		{ID: "SECRET-PROBE", Service: "httpd", Pattern: `(?i)(?:^|[\s"'])/(?:\.env(?:\.[a-z]+)?|\.git/(?:config|HEAD)|wp-config\.php\.bak|actuator/env)(?:[?\s"'/]|$)`, Severity: 25},
		// Low single-hit severity so legitimate Jetpack/WooCommerce/mobile app calls never auto-ban on 4 requests.
		{ID: "WP-XMLRPC", Service: "httpd", Pattern: `(?i)POST\s+/xmlrpc\.php(?:[?\s]|$)`, Severity: 5},
	}
}

// NewEngine constructs an advisory engine pre-loaded with 2024-2026 RE2 exploit signatures.
func NewEngine() *Engine {
	e := &Engine{}
	list := make([]CompiledSignature, 0, len(defaultSignatures()))
	for _, r := range defaultSignatures() {
		if re, err := regexp.Compile(r.Pattern); err == nil {
			list = append(list, CompiledSignature{
				ID:       r.ID,
				Service:  r.Service,
				Severity: r.Severity,
				Regexp:   re,
			})
		}
	}
	e.sigs.Store(&list)
	return e
}

// LoadAdvisoryFeedJSON strictly decodes a pure-data advisory feed with the default signature limit.
func LoadAdvisoryFeedJSON(raw []byte) (*LoadedFeed, error) {
	return LoadAdvisoryFeedJSONWithLimit(raw, DefaultMaxSignatures)
}

// LoadAdvisoryFeedJSONWithLimit strictly decodes a pure-data advisory feed (DisallowUnknownFields,
// EOF check, signature count cap, severity bounds, and empty-match regex guard).
func LoadAdvisoryFeedJSONWithLimit(raw []byte, maxSignatures int) (*LoadedFeed, error) {
	if maxSignatures <= 0 {
		maxSignatures = DefaultMaxSignatures
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var f AdvisoryFeed
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("strict advisory decode failed: %w", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, errors.New("advisory feed contains trailing JSON data")
	}
	if f.Schema != AdvisoryFeedSchema {
		return nil, fmt.Errorf("unsupported advisory schema %q", f.Schema)
	}
	if len(f.Signatures) > maxSignatures {
		return nil, fmt.Errorf("advisory feed exceeds max signatures (%d > %d)", len(f.Signatures), maxSignatures)
	}
	compiled := make([]CompiledSignature, 0, len(f.Signatures))
	for _, s := range f.Signatures {
		if strings.TrimSpace(s.ID) == "" || s.Pattern == "" {
			return nil, errors.New("advisory signature requires non-empty id and pattern")
		}
		if len(s.Pattern) > 512 {
			return nil, fmt.Errorf("advisory signature %q exceeds max length 512", s.ID)
		}
		if s.Severity < 1 || s.Severity > MaxRuleSeverity {
			return nil, fmt.Errorf("advisory signature %q severity %d out of range 1..%d", s.ID, s.Severity, MaxRuleSeverity)
		}
		re, err := regexp.Compile(s.Pattern)
		if err != nil {
			return nil, fmt.Errorf("advisory signature %q invalid RE2: %w", s.ID, err)
		}
		if re.MatchString("") {
			return nil, fmt.Errorf("advisory signature %q matches empty string (refused to prevent mass self-ban)", s.ID)
		}
		compiled = append(compiled, CompiledSignature{
			ID:       s.ID,
			Service:  strings.ToLower(strings.TrimSpace(s.Service)),
			Severity: s.Severity,
			Regexp:   re,
		})
	}
	return &LoadedFeed{Version: f.Version, Compiled: compiled}, nil
}

// AddFeed atomically appends validated custom feed signatures (copy-on-write, race-free).
func (e *Engine) AddFeed(f *LoadedFeed) {
	if f == nil || len(f.Compiled) == 0 {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	cur := e.sigs.Load()
	var next []CompiledSignature
	if cur != nil {
		next = make([]CompiledSignature, len(*cur), len(*cur)+len(f.Compiled))
		copy(next, *cur)
	} else {
		next = make([]CompiledSignature, 0, len(f.Compiled))
	}
	next = append(next, f.Compiled...)
	e.sigs.Store(&next)
}

func normalizeServiceFamily(svc string) string {
	switch strings.ToLower(strings.TrimSpace(svc)) {
	case "httpd", "nginx", "apache", "apache2", "caddy", "json_ja4", "k8s_json", "k8s", "modsecurity", "coraza", "waf":
		return "httpd"
	case "sshd", "ssh":
		return "sshd"
	case "mail", "exim", "dovecot", "postfix":
		return "mail"
	default:
		return strings.ToLower(strings.TrimSpace(svc))
	}
}

// MatchLine returns the first matching modern exploit signature regardless of service.
func (e *Engine) MatchLine(line string) (CompiledSignature, bool) {
	return e.MatchLineForService("", line)
}

// MatchLineForService returns the first matching exploit signature whose service scope matches service.
func (e *Engine) MatchLineForService(service, line string) (CompiledSignature, bool) {
	ptr := e.sigs.Load()
	if ptr == nil {
		return CompiledSignature{}, false
	}
	wantFam := normalizeServiceFamily(service)
	for _, s := range *ptr {
		if wantFam != "" && s.Service != "" && normalizeServiceFamily(s.Service) != wantFam {
			continue
		}
		if s.Regexp.MatchString(line) {
			return s, true
		}
	}
	return CompiledSignature{}, false
}

// EvaluateInventory inspects detected versions for End-of-Life branches and known critical CVE ranges.
func (e *Engine) EvaluateInventory(items []inventory.Component) []Finding {
	var out []Finding
	for _, c := range items {
		if !c.Version.Valid {
			continue
		}
		switch strings.ToLower(c.Name) {
		case "php":
			if c.Version.Major < 8 || (c.Version.Major == 8 && c.Version.Minor <= 1) {
				out = append(out, Finding{
					Component: "php",
					Version:   c.Version.String(),
					Binary:    c.Binary,
					Severity:  "high",
					ID:        "PHP-EOL",
					Summary:   fmt.Sprintf("PHP %s is End-of-Life; virtual-patch tightening enabled for PHP-CGI/RCE probes.", c.Version.String()),
				})
			} else if c.Version.Major == 8 && c.Version.Minor == 2 {
				out = append(out, Finding{
					Component: "php",
					Version:   c.Version.String(),
					Binary:    c.Binary,
					Severity:  "medium",
					ID:        "PHP-8.2-EOL-WINDOW",
					Summary:   fmt.Sprintf("PHP %s reaches security End-of-Life Dec 31, 2026; plan upgrade to PHP 8.3/8.4.", c.Version.String()),
				})
			}
		case "apache":
			if c.Version.Major == 2 && c.Version.Minor == 4 && (c.Version.Patch == 49 || c.Version.Patch == 50) {
				out = append(out, Finding{
					Component: "apache",
					Version:   c.Version.String(),
					Binary:    c.Binary,
					Severity:  "critical",
					ID:        "CVE-2021-41773/42013",
					Summary:   "Apache 2.4.49/2.4.50 vulnerable to path traversal & RCE; upgrade immediately.",
				})
			}
		case "openssh":
			// Broad heuristic flag for regreSSHion CVE-2024-6387 (8.5p1 <= v < 9.8p1).
			if c.Version.Major == 8 && c.Version.Minor >= 5 || (c.Version.Major == 9 && c.Version.Minor < 8) {
				out = append(out, Finding{
					Component: "openssh",
					Version:   c.Version.String(),
					Binary:    c.Binary,
					Severity:  "high",
					ID:        "CVE-2024-6387-CHECK",
					Summary:   "Verify distro security backport for OpenSSH regreSSHion (CVE-2024-6387).",
				})
			}
		case "nginx":
			if c.Version.Major == 1 && (c.Version.Minor < 24 || (c.Version.Minor == 25 && c.Version.Patch < 3)) {
				out = append(out, Finding{
					Component: "nginx",
					Version:   c.Version.String(),
					Binary:    c.Binary,
					Severity:  "medium",
					ID:        "NGINX-CVE-2023-44487-CHECK",
					Summary:   "Older Nginx branch detected; verify HTTP/2 Rapid Reset (CVE-2023-44487) patch level.",
				})
			}
		}
	}
	return out
}

// RecommendedMultiplier raises detection sensitivity when a host runs EoL or vulnerable versions
// (never blindly blocking legitimate traffic, only tightening exploit/probe weighting).
func (e *Engine) RecommendedMultiplier(component string, findings []Finding) float64 {
	mult := 1.0
	for _, f := range findings {
		if !strings.EqualFold(f.Component, component) {
			continue
		}
		switch f.Severity {
		case "critical":
			if mult < 1.5 {
				mult = 1.5
			}
		case "high":
			if mult < 1.25 {
				mult = 1.25
			}
		case "medium":
			if mult < 1.1 {
				mult = 1.1
			}
		}
	}
	return mult
}
