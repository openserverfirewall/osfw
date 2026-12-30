package advisory

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/snowsoft/trustwall/internal/inventory"
)

const AdvisoryFeedSchema = "trustwall.advisory.v1"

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
	sigs []CompiledSignature
}

func defaultSignatures() []SignatureRule {
	return []SignatureRule{
		{ID: "CVE-2024-4577", Service: "httpd", Pattern: `(?i)(?:%ad|\xad)-d[+\s]*(?:allow_url_include|auto_prepend_file)`, Severity: 35},
		{ID: "CVE-2021-41773", Service: "httpd", Pattern: `(?i)(?:\.%2e|%2e\.|%2e%2e)/(?:etc/passwd|bin/sh|cgi-bin)`, Severity: 35},
		{ID: "PHPUNIT-RCE", Service: "httpd", Pattern: `(?i)/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin\.php`, Severity: 35},
		{ID: "LOG4SHELL", Service: "httpd", Pattern: `(?i)\$\{jndi:(?:ldap|ldaps|rmi|dns|iiop)://`, Severity: 35},
		{ID: "CLOUD-SSRF", Service: "httpd", Pattern: `169\.254\.169\.254/latest/meta-data`, Severity: 35},
		{ID: "SECRET-PROBE", Service: "httpd", Pattern: `(?i)(?:GET|POST|HEAD)\s+/(?:\.env|\.git/config|wp-config\.php\.bak|actuator/env)(?:[?\s]|$)`, Severity: 25},
		{ID: "WP-XMLRPC", Service: "httpd", Pattern: `(?i)POST\s+/xmlrpc\.php(?:[?\s]|$)`, Severity: 20},
	}
}

// NewEngine constructs an advisory engine pre-loaded with 2024-2026 RE2 exploit signatures.
func NewEngine() *Engine {
	e := &Engine{}
	for _, r := range defaultSignatures() {
		if re, err := regexp.Compile(r.Pattern); err == nil {
			e.sigs = append(e.sigs, CompiledSignature{
				ID:       r.ID,
				Service:  r.Service,
				Severity: r.Severity,
				Regexp:   re,
			})
		}
	}
	return e
}

// LoadAdvisoryFeedJSON strictly decodes a pure-data advisory feed (DisallowUnknownFields + EOF check).
func LoadAdvisoryFeedJSON(raw []byte) (*LoadedFeed, error) {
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
	compiled := make([]CompiledSignature, 0, len(f.Signatures))
	for _, s := range f.Signatures {
		if strings.TrimSpace(s.ID) == "" || s.Pattern == "" {
			return nil, errors.New("advisory signature requires non-empty id and pattern")
		}
		if len(s.Pattern) > 512 {
			return nil, fmt.Errorf("advisory signature %q exceeds max length 512", s.ID)
		}
		re, err := regexp.Compile(s.Pattern)
		if err != nil {
			return nil, fmt.Errorf("advisory signature %q invalid RE2: %w", s.ID, err)
		}
		compiled = append(compiled, CompiledSignature{
			ID:       s.ID,
			Service:  s.Service,
			Severity: s.Severity,
			Regexp:   re,
		})
	}
	return &LoadedFeed{Version: f.Version, Compiled: compiled}, nil
}

// AddFeed atomically appends validated custom feed signatures.
func (e *Engine) AddFeed(f *LoadedFeed) {
	if f == nil || len(f.Compiled) == 0 {
		return
	}
	e.sigs = append(e.sigs, f.Compiled...)
}

// MatchLine returns the first matching modern exploit signature for line.
func (e *Engine) MatchLine(line string) (CompiledSignature, bool) {
	for _, s := range e.sigs {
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
			if c.Version.Major == 1 && c.Version.Minor < 24 {
				out = append(out, Finding{
					Component: "nginx",
					Version:   c.Version.String(),
					Binary:    c.Binary,
					Severity:  "medium",
					ID:        "NGINX-OLD",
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
