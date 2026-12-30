package waap

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// CustomRule defines a pure-data WAAP web request rule (no code execution).
type CustomRule struct {
	ID          string   `yaml:"id" json:"id"`
	PathPrefix  string   `yaml:"path_prefix" json:"path_prefix"`
	Methods     []string `yaml:"methods,omitempty" json:"methods,omitempty"`
	StatusCodes []int    `yaml:"status_codes,omitempty" json:"status_codes,omitempty"`
	Action      string   `yaml:"action" json:"action"` // "score" | "alert" | "ban"
	Severity    int      `yaml:"severity" json:"severity"`
}

// RuleSet wraps a list of validated custom WAAP rules loaded from YAML.
type RuleSet struct {
	Rules []CustomRule `yaml:"rules" json:"rules"`
}

// LoadRuleSetYAML strictly decodes custom WAAP rules (KnownFields(true), bounds checks).
func LoadRuleSetYAML(data []byte) (*RuleSet, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var rs RuleSet
	if err := dec.Decode(&rs); err != nil && err != io.EOF {
		return nil, fmt.Errorf("strict WAAP rule decode failed: %w", err)
	}
	seen := make(map[string]bool)
	for i := range rs.Rules {
		r := &rs.Rules[i]
		r.ID = strings.TrimSpace(r.ID)
		r.Action = strings.ToLower(strings.TrimSpace(r.Action))
		if r.ID == "" || !strings.HasPrefix(r.PathPrefix, "/") {
			return nil, errors.New("WAAP rule requires non-empty id and path_prefix starting with '/'")
		}
		if seen[r.ID] {
			return nil, fmt.Errorf("duplicate WAAP rule id %q", r.ID)
		}
		seen[r.ID] = true
		if !slices.Contains([]string{"score", "alert", "ban"}, r.Action) {
			return nil, fmt.Errorf("WAAP rule %q invalid action %q", r.ID, r.Action)
		}
		if r.Severity < 1 || r.Severity > 100 {
			return nil, fmt.Errorf("WAAP rule %q severity %d out of range 1..100", r.ID, r.Severity)
		}
		for j := range r.Methods {
			r.Methods[j] = strings.ToUpper(strings.TrimSpace(r.Methods[j]))
		}
		for _, code := range r.StatusCodes {
			if code < 100 || code > 599 {
				return nil, fmt.Errorf("WAAP rule %q invalid HTTP status %d", r.ID, code)
			}
		}
	}
	return &rs, nil
}

// Match evaluates method, path, and status against all loaded custom rules in order.
func (rs *RuleSet) Match(method, path string, status int) (CustomRule, bool) {
	if rs == nil {
		return CustomRule{}, false
	}
	m := strings.ToUpper(strings.TrimSpace(method))
	for _, r := range rs.Rules {
		if !strings.HasPrefix(path, r.PathPrefix) {
			continue
		}
		if len(r.Methods) > 0 && !slices.Contains(r.Methods, m) {
			continue
		}
		if len(r.StatusCodes) > 0 && !slices.Contains(r.StatusCodes, status) {
			continue
		}
		return r, true
	}
	return CustomRule{}, false
}
