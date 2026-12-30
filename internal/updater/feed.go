package updater

import (
	"net/netip"
	"regexp"
	"time"

	"github.com/openserverfirewall/osfw/pkg/protocol"
)

const FeedSchema = "nlkfw.feed.v1"

// FeedBundle is the strict Channel 1 data-only format.
// Decoding uses DisallowUnknownFields() so allowlist, exemption, profile, or exec
// keys are rejected immediately.
type FeedBundle struct {
	Schema      string                       `json:"schema"`
	FeedName    string                       `json:"feed_name"`
	Version     uint64                       `json:"version"`
	PublishedAt time.Time                    `json:"published_at"`
	ExpiresAt   time.Time                    `json:"expires_at"`
	DenyCIDRs   []string                     `json:"deny_cidrs,omitempty"`
	Rules       []protocol.FeedSignatureRule `json:"rules,omitempty"`
	Signatures  []Signature                  `json:"signatures"`
}

// FeedPolicy caps feed size, growth ratio, and RE2 signature complexity.
type FeedPolicy struct {
	MaxEntries    int
	MaxDeltaRatio float64
	MaxRegexLen   int
	MaxSignatures int
}

// VerifiedFeed holds validated pure-data CIDR prefixes and compiled RE2 rules.
type VerifiedFeed struct {
	FeedName string
	Version  uint64
	DenyCIDRs []netip.Prefix
	Rules     []CompiledRule
}

// CompiledRule pairs feed metadata with a linear-time Go RE2 regexp.
type CompiledRule struct {
	Rule   protocol.FeedSignatureRule
	Regexp *regexp.Regexp
}
