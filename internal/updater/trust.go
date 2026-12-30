package updater

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
)

const RootSchema = "nlkfw.root.v1"

// Signature holds a single Ed25519 signature over canonical payload bytes.
type Signature struct {
	KeyID string `json:"key_id"`
	Alg   string `json:"alg"`
	Sig   string `json:"sig"`
}

// KeyEntry pairs a maintainer/feed key identifier with its base64 Ed25519 public key.
type KeyEntry struct {
	KeyID     string `json:"key_id"`
	PublicKey string `json:"public_key"`
}

// TrustRoot defines pinned M-of-N root keys and delegated feed keys.
type TrustRoot struct {
	Schema             string      `json:"schema"`
	Version            uint64      `json:"version"`
	Threshold          int         `json:"threshold"`
	EmergencyThreshold int         `json:"emergency_threshold"`
	RootKeys           []KeyEntry  `json:"root_keys"`
	FeedThreshold      int         `json:"feed_threshold"`
	FeedKeys           []KeyEntry  `json:"feed_keys"`
	ExpiresAt          time.Time   `json:"expires_at"`
	Signatures         []Signature `json:"signatures"`
}

// SignPayload creates a detached Ed25519 Signature over canonical payload bytes.
func SignPayload(payload []byte, keyID string, priv ed25519.PrivateKey) (Signature, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return Signature{}, fmt.Errorf("invalid ed25519 private key length %d", len(priv))
	}
	if keyID == "" {
		return Signature{}, errors.New("key_id is required")
	}
	sig := ed25519.Sign(priv, payload)
	return Signature{
		KeyID: keyID,
		Alg:   "ed25519",
		Sig:   base64.StdEncoding.EncodeToString(sig),
	}, nil
}

// VerifyThreshold enforces that at least threshold UNIQUE keys from allowed validly signed payload.
func VerifyThreshold(payload []byte, sigs []Signature, allowed []KeyEntry, threshold int) error {
	if threshold <= 0 {
		return errors.New("threshold must be positive")
	}
	keyMap := make(map[string]ed25519.PublicKey, len(allowed))
	for _, entry := range allowed {
		if entry.KeyID == "" {
			return errors.New("allowed key entry missing key_id")
		}
		if _, dup := keyMap[entry.KeyID]; dup {
			return fmt.Errorf("duplicate key_id %q in allowed key list", entry.KeyID)
		}
		pubBytes, err := base64.StdEncoding.DecodeString(entry.PublicKey)
		if err != nil || len(pubBytes) != ed25519.PublicKeySize {
			return fmt.Errorf("invalid public key for key_id %q", entry.KeyID)
		}
		keyMap[entry.KeyID] = ed25519.PublicKey(pubBytes)
	}

	seen := make(map[string]bool)
	validCount := 0
	for _, s := range sigs {
		if s.Alg != "ed25519" {
			continue
		}
		if seen[s.KeyID] {
			continue // prevent duplicate key_id inflation
		}
		pub, ok := keyMap[s.KeyID]
		if !ok {
			continue
		}
		sigBytes, err := base64.StdEncoding.DecodeString(s.Sig)
		if err != nil || len(sigBytes) != ed25519.SignatureSize {
			continue
		}
		if ed25519.Verify(pub, payload, sigBytes) {
			seen[s.KeyID] = true
			validCount++
		}
	}
	if validCount < threshold {
		return fmt.Errorf("insufficient valid unique signatures: got %d, need %d", validCount, threshold)
	}
	return nil
}

func (r *TrustRoot) validateFields() error {
	if r.Schema != RootSchema {
		return fmt.Errorf("unsupported root schema %q", r.Schema)
	}
	if r.Version == 0 {
		return errors.New("root version must be >= 1")
	}
	if r.Threshold <= 0 || r.Threshold > len(r.RootKeys) {
		return fmt.Errorf("invalid root threshold %d for %d keys", r.Threshold, len(r.RootKeys))
	}
	if r.EmergencyThreshold != 0 && (r.EmergencyThreshold < r.Threshold || r.EmergencyThreshold > len(r.RootKeys)) {
		return fmt.Errorf("invalid emergency_threshold %d for %d root keys", r.EmergencyThreshold, len(r.RootKeys))
	}
	if len(r.FeedKeys) > 0 && (r.FeedThreshold <= 0 || r.FeedThreshold > len(r.FeedKeys)) {
		return fmt.Errorf("invalid feed_threshold %d for %d feed keys", r.FeedThreshold, len(r.FeedKeys))
	}
	return nil
}

// VerifySelf checks that a TrustRoot is properly formed and signed by its own M-of-N keys.
func (r *TrustRoot) VerifySelf() error {
	if err := r.validateFields(); err != nil {
		return err
	}
	payload, err := CanonicalJSONWithoutSignatures(r)
	if err != nil {
		return err
	}
	return VerifyThreshold(payload, r.Signatures, r.RootKeys, r.Threshold)
}

// VerifyTrustRootBytes strictly decodes raw JSON, verifies canonical self-signature,
// and checks expiration against now.
func VerifyTrustRootBytes(rawJSON []byte, now time.Time) (*TrustRoot, error) {
	dec := json.NewDecoder(bytes.NewReader(rawJSON))
	dec.DisallowUnknownFields()
	var r TrustRoot
	if err := dec.Decode(&r); err != nil {
		return nil, fmt.Errorf("strict trust root decode failed: %w", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, errors.New("trust root contains trailing JSON data")
	}
	if err := r.validateFields(); err != nil {
		return nil, err
	}
	if !r.ExpiresAt.After(now) {
		return nil, fmt.Errorf("trust root expired at %s", r.ExpiresAt.Format(time.RFC3339))
	}
	payload, err := CanonicalJSONBytesWithoutSignatures(rawJSON)
	if err != nil {
		return nil, err
	}
	if err := VerifyThreshold(payload, r.Signatures, r.RootKeys, r.Threshold); err != nil {
		return nil, fmt.Errorf("trust root self-verification failed: %w", err)
	}
	return &r, nil
}

// RotateTrustRoot validates a transition from current to next root:
// monotonic version, non-expired, signed by current M-of-N AND self-signed by next M-of-N.
func RotateTrustRoot(current, next *TrustRoot, now time.Time) error {
	if next == nil || current == nil {
		return errors.New("current and next trust roots are required")
	}
	if next.Version <= current.Version {
		return fmt.Errorf("root rollback rejected: next version %d <= current %d", next.Version, current.Version)
	}
	if !next.ExpiresAt.After(now) {
		return fmt.Errorf("next trust root expired at %s", next.ExpiresAt.Format(time.RFC3339))
	}
	if err := next.VerifySelf(); err != nil {
		return fmt.Errorf("next root self-verification failed: %w", err)
	}
	payload, err := CanonicalJSONWithoutSignatures(next)
	if err != nil {
		return err
	}
	if err := VerifyThreshold(payload, next.Signatures, current.RootKeys, current.Threshold); err != nil {
		return fmt.Errorf("next root not authorized by current root quorum: %w", err)
	}
	return nil
}
