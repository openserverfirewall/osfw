package updater

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/openserverfirewall/osfw/internal/whitelist"
	"github.com/openserverfirewall/osfw/pkg/protocol"
)

func verifyBinaryManifestWithPayload(
	m *BinaryManifest,
	payload []byte,
	root *TrustRoot,
	pol BinaryPolicy,
	currentSeq uint64,
	firstSeenAt time.Time,
	now time.Time,
) (bool, error) {
	if m == nil || root == nil {
		return false, errors.New("manifest and trust root are required")
	}
	if m.Schema != BinarySchema {
		return false, fmt.Errorf("unsupported binary manifest schema %q", m.Schema)
	}
	if m.Channel != "binary" {
		return false, fmt.Errorf("invalid binary channel %q", m.Channel)
	}
	if pol.Track != "" && m.Track != pol.Track {
		return false, fmt.Errorf("track mismatch: manifest=%q policy=%q", m.Track, pol.Track)
	}
	if m.Seq <= currentSeq {
		return false, fmt.Errorf("rollback rejected: seq %d <= current %d", m.Seq, currentSeq)
	}
	if !m.ExpiresAt.After(now) {
		return false, fmt.Errorf("manifest expired at %s (possible freeze attack)", m.ExpiresAt.Format(time.RFC3339))
	}
	if err := VerifyThreshold(payload, m.Signatures, root.RootKeys, root.Threshold); err != nil {
		return false, fmt.Errorf("binary manifest quorum failed: %w", err)
	}

	// Emergency bypass is opt-in and always requires stricter EmergencyThreshold (e.g. N-of-N).
	if m.EmergencyBypass && pol.AllowEmergencyBypass {
		eth := root.EmergencyThreshold
		if eth <= root.Threshold {
			eth = len(root.RootKeys)
		}
		if err := VerifyThreshold(payload, m.Signatures, root.RootKeys, eth); err != nil {
			return false, fmt.Errorf("emergency bypass requires %d-of-%d signatures: %w", eth, len(root.RootKeys), err)
		}
		return true, nil
	}

	if firstSeenAt.IsZero() {
		return false, nil
	}
	if pol.SoakPeriod > 0 && now.Sub(firstSeenAt) < pol.SoakPeriod {
		return false, nil
	}
	return true, nil
}

// VerifyBinaryManifest verifies a BinaryManifest struct re-serialized canonically.
func VerifyBinaryManifest(
	m *BinaryManifest,
	root *TrustRoot,
	pol BinaryPolicy,
	currentSeq uint64,
	firstSeenAt time.Time,
	now time.Time,
) (bool, error) {
	if m == nil {
		return false, errors.New("manifest is required")
	}
	payload, err := CanonicalJSONWithoutSignatures(m)
	if err != nil {
		return false, err
	}
	return verifyBinaryManifestWithPayload(m, payload, root, pol, currentSeq, firstSeenAt, now)
}

// VerifyBinaryManifestBytes strictly decodes raw JSON and verifies signatures over the
// exact original JSON payload (avoiding struct omitempty/timestamp drift).
func VerifyBinaryManifestBytes(
	rawJSON []byte,
	root *TrustRoot,
	pol BinaryPolicy,
	currentSeq uint64,
	firstSeenAt time.Time,
	now time.Time,
) (*BinaryManifest, bool, error) {
	dec := json.NewDecoder(bytes.NewReader(rawJSON))
	dec.DisallowUnknownFields()
	var m BinaryManifest
	if err := dec.Decode(&m); err != nil {
		return nil, false, fmt.Errorf("strict binary manifest decode failed: %w", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, false, errors.New("binary manifest contains trailing JSON data")
	}
	payload, err := CanonicalJSONBytesWithoutSignatures(rawJSON)
	if err != nil {
		return nil, false, err
	}
	ready, err := verifyBinaryManifestWithPayload(&m, payload, root, pol, currentSeq, firstSeenAt, now)
	if err != nil {
		return nil, false, err
	}
	return &m, ready, nil
}

// VerifyArtifactBytes validates exact positive size and SHA-256 digest of a downloaded binary.
func VerifyArtifactBytes(data []byte, expected Artifact) error {
	if expected.Size <= 0 {
		return fmt.Errorf("artifact size must be positive, got %d", expected.Size)
	}
	if int64(len(data)) != expected.Size {
		return fmt.Errorf("artifact size mismatch: got %d want %d", len(data), expected.Size)
	}
	sum := sha256.Sum256(data)
	gotHex := hex.EncodeToString(sum[:])
	wantHex := strings.ToLower(strings.TrimSpace(expected.SHA256))
	if subtle.ConstantTimeCompare([]byte(gotHex), []byte(wantHex)) != 1 {
		return fmt.Errorf("artifact sha256 mismatch: got %s want %s", gotHex, wantHex)
	}
	return nil
}

// VerifyFeedBundle strictly validates a Channel 1 deny-CIDR/RE2 feed bundle.
// Unknown fields (allowlist, exemptions, profile, exec) and trailing JSON are rejected immediately.
func VerifyFeedBundle(
	rawJSON []byte,
	root *TrustRoot,
	guard *whitelist.Guard,
	pol FeedPolicy,
	prevVersion uint64,
	prevEntryCount int,
	now time.Time,
) (*VerifiedFeed, error) {
	if root == nil || guard == nil {
		return nil, errors.New("trust root and whitelist guard are required")
	}
	dec := json.NewDecoder(bytes.NewReader(rawJSON))
	dec.DisallowUnknownFields()
	var b FeedBundle
	if err := dec.Decode(&b); err != nil {
		return nil, fmt.Errorf("strict feed decode failed: %w", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, errors.New("feed bundle contains trailing JSON data")
	}
	if b.Schema != FeedSchema {
		return nil, fmt.Errorf("unsupported feed schema %q", b.Schema)
	}
	if b.FeedName == "" {
		return nil, errors.New("feed_name is required")
	}
	if b.Version <= prevVersion {
		return nil, fmt.Errorf("feed rollback rejected: version %d <= %d", b.Version, prevVersion)
	}
	if !b.ExpiresAt.After(now) {
		return nil, fmt.Errorf("feed expired at %s", b.ExpiresAt.Format(time.RFC3339))
	}

	payload, err := CanonicalJSONBytesWithoutSignatures(rawJSON)
	if err != nil {
		return nil, err
	}
	if err := VerifyThreshold(payload, b.Signatures, root.FeedKeys, root.FeedThreshold); err != nil {
		return nil, fmt.Errorf("feed signature verification failed: %w", err)
	}

	if pol.MaxEntries > 0 && len(b.DenyCIDRs) > pol.MaxEntries {
		return nil, fmt.Errorf("feed exceeds max_entries (%d > %d)", len(b.DenyCIDRs), pol.MaxEntries)
	}
	if prevEntryCount > 0 && pol.MaxDeltaRatio > 0 && len(b.DenyCIDRs) > prevEntryCount {
		growth := float64(len(b.DenyCIDRs)-prevEntryCount) / float64(prevEntryCount)
		if growth > pol.MaxDeltaRatio {
			return nil, fmt.Errorf("feed delta growth %.2f exceeds max_delta_ratio %.2f (%d -> %d)", growth, pol.MaxDeltaRatio, prevEntryCount, len(b.DenyCIDRs))
		}
	}

	prefixes := make([]netip.Prefix, 0, len(b.DenyCIDRs))
	for _, s := range b.DenyCIDRs {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, fmt.Errorf("invalid feed CIDR %q: %w", s, err)
		}
		cp, err := protocol.CanonicalPrefix(p)
		if err != nil {
			return nil, err
		}
		if prot, origin := guard.IsProtectedPrefix(cp); prot {
			return nil, fmt.Errorf("feed %q overlaps protected prefix %s (%s)", b.FeedName, cp, origin)
		}
		prefixes = append(prefixes, cp)
	}

	if pol.MaxSignatures > 0 && len(b.Rules) > pol.MaxSignatures {
		return nil, fmt.Errorf("feed rules exceed max_signatures (%d > %d)", len(b.Rules), pol.MaxSignatures)
	}
	compiled := make([]CompiledRule, 0, len(b.Rules))
	for _, r := range b.Rules {
		if strings.TrimSpace(r.ID) == "" {
			return nil, errors.New("feed rule id cannot be empty")
		}
		if r.Pattern == "" {
			return nil, fmt.Errorf("rule %q pattern cannot be empty", r.ID)
		}
		if pol.MaxRegexLen > 0 && len(r.Pattern) > pol.MaxRegexLen {
			return nil, fmt.Errorf("rule %q pattern length %d exceeds max %d", r.ID, len(r.Pattern), pol.MaxRegexLen)
		}
		re, err := regexp.Compile(r.Pattern)
		if err != nil {
			return nil, fmt.Errorf("rule %q invalid RE2 pattern: %w", r.ID, err)
		}
		compiled = append(compiled, CompiledRule{Rule: r, Regexp: re})
	}

	return &VerifiedFeed{
		FeedName:  b.FeedName,
		Version:   b.Version,
		DenyCIDRs: prefixes,
		Rules:     compiled,
	}, nil
}
