package updater

import "time"

const BinarySchema = "nlkfw.update.v1"

// Artifact describes a single OS/arch binary inside a signed BinaryManifest.
type Artifact struct {
	OS               string `json:"os"`
	Arch             string `json:"arch"`
	URL              string `json:"url"`
	SHA256           string `json:"sha256"`
	Size             int64  `json:"size"`
	ReproChecksumRef string `json:"repro_checksum_ref,omitempty"`
}

// BinaryManifest represents a signed Channel 2 executable release.
// NOTE: PublishedAt is informational only; soak periods are ALWAYS computed from
// the client-persisted first_seen_at timestamp.
type BinaryManifest struct {
	Schema           string      `json:"schema"`
	Channel          string      `json:"channel"`
	Track            string      `json:"track"`
	Seq              uint64      `json:"seq"`
	Version          string      `json:"version"`
	PublishedAt      time.Time   `json:"published_at"`
	ExpiresAt        time.Time   `json:"expires_at"`
	MinCompatibleSeq uint64      `json:"min_compatible_seq"`
	EmergencyBypass  bool        `json:"emergency_bypass,omitempty"`
	Artifacts        []Artifact  `json:"artifacts"`
	Signatures       []Signature `json:"signatures"`
}

// BinaryPolicy configures local client verification thresholds for Channel 2 updates.
type BinaryPolicy struct {
	SoakPeriod           time.Duration
	AllowEmergencyBypass bool
	Track                string
}
