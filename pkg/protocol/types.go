package protocol

import (
	"errors"
	"fmt"
	"net/netip"
	"time"
)

// Direction specifies which traffic direction a ban applies to.
type Direction string

const (
	DirectionBoth    Direction = "both"
	DirectionInbound Direction = "inbound"
)

// Valid reports whether d is a supported ban direction.
func (d Direction) Valid() bool {
	return d == DirectionBoth || d == DirectionInbound
}

// CanonicalPrefix masks host bits and unmaps IPv4-mapped IPv6 prefixes (bits >= 96)
// into their canonical IPv4 form.
func CanonicalPrefix(p netip.Prefix) (netip.Prefix, error) {
	if !p.IsValid() {
		return netip.Prefix{}, errors.New("invalid IP prefix")
	}
	masked := p.Masked()
	if masked.Addr().Is4In6() && masked.Bits() >= 96 {
		return netip.PrefixFrom(masked.Addr().Unmap(), masked.Bits()-96).Masked(), nil
	}
	return masked, nil
}

// BanRequest describes a temporary or permanent IP/CIDR block.
type BanRequest struct {
	Target    netip.Prefix  `json:"target"`
	Direction Direction     `json:"direction"`
	Duration  time.Duration `json:"duration"`
	Reason    string        `json:"reason"`
	Source    string        `json:"source"`
	CreatedAt time.Time     `json:"created_at"`
}

// Normalize validates and canonicalizes a BanRequest, defaulting empty Direction to DirectionBoth.
func (r BanRequest) Normalize() (BanRequest, error) {
	if !r.Target.IsValid() {
		return BanRequest{}, errors.New("ban target prefix is required")
	}
	canon, err := CanonicalPrefix(r.Target)
	if err != nil {
		return BanRequest{}, err
	}
	if r.Direction == "" {
		r.Direction = DirectionBoth
	}
	if !r.Direction.Valid() {
		return BanRequest{}, fmt.Errorf("invalid ban direction %q", r.Direction)
	}
	if r.Duration < 0 {
		return BanRequest{}, errors.New("ban duration cannot be negative")
	}
	r.Target = canon
	return r, nil
}

// SecurityEvent is a normalized event ingested from OS logs or external integrations.
type SecurityEvent struct {
	ID        string            `json:"id"`
	SourceIP  netip.Addr        `json:"source_ip"`
	Service   string            `json:"service"`
	EventType string            `json:"event_type"`
	Severity  int               `json:"severity"`
	RawLine   string            `json:"raw_line"`
	Timestamp time.Time         `json:"timestamp"`
	Fields    map[string]string `json:"fields,omitempty"`
}

// FeedSignatureRule is a pure-data RE2 detection rule delivered via Channel 1 feeds.
type FeedSignatureRule struct {
	ID       string `json:"id"`
	Service  string `json:"service"`
	Pattern  string `json:"pattern"`
	Severity int    `json:"severity"`
}

// UpdateStatus reports updater progress for CLI/IPC/API callers.
type UpdateStatus struct {
	Channel       string    `json:"channel"`
	CurrentSeq    uint64    `json:"current_seq"`
	StagedSeq     uint64    `json:"staged_seq"`
	StagedVersion string    `json:"staged_version"`
	FirstSeenAt   time.Time `json:"first_seen_at"`
	ReadyToApply  bool      `json:"ready_to_apply"`
}
