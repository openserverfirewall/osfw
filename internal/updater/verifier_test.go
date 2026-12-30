package updater

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"github.com/openserverfirewall/osfw/internal/whitelist"
	"github.com/openserverfirewall/osfw/pkg/protocol"
)

func buildTestRoot(t *testing.T, now time.Time) (*TrustRoot, map[string]ed25519.PrivateKey) {
	t.Helper()
	k1, p1 := genKey(t, "m1")
	k2, p2 := genKey(t, "m2")
	k3, p3 := genKey(t, "m3")
	fk, fp := genKey(t, "feed-1")
	root := &TrustRoot{
		Schema:             RootSchema,
		Version:            1,
		Threshold:          2,
		EmergencyThreshold: 3,
		RootKeys:           []KeyEntry{k1, k2, k3},
		FeedThreshold:      1,
		FeedKeys:           []KeyEntry{fk},
		ExpiresAt:          now.Add(365 * 24 * time.Hour),
	}
	privs := map[string]ed25519.PrivateKey{"m1": p1, "m2": p2, "m3": p3, "feed-1": fp}
	return root, privs
}

func signBinary(t *testing.T, m *BinaryManifest, privs map[string]ed25519.PrivateKey, keyIDs ...string) {
	t.Helper()
	m.Signatures = nil
	payload, err := CanonicalJSONWithoutSignatures(m)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range keyIDs {
		sig, err := SignPayload(payload, id, privs[id])
		if err != nil {
			t.Fatal(err)
		}
		m.Signatures = append(m.Signatures, sig)
	}
}

func TestVerifyBinaryManifestSoakRollbackFreezeAndEmergency(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	root, privs := buildTestRoot(t, now)
	pol := BinaryPolicy{SoakPeriod: 72 * time.Hour, AllowEmergencyBypass: false, Track: "stable"}

	m := &BinaryManifest{
		Schema:      BinarySchema,
		Channel:     "binary",
		Track:       "stable",
		Seq:         10,
		Version:     "1.2.0",
		PublishedAt: now.Add(-30 * 24 * time.Hour), // backdated! must NOT bypass client first_seen_at soak
		ExpiresAt:   now.Add(30 * 24 * time.Hour),
		Artifacts:   []Artifact{{OS: "linux", Arch: "amd64", SHA256: "abc", Size: 10}},
	}
	signBinary(t, m, privs, "m1", "m2")

	// Backdated PublishedAt must still wait for client-persisted first_seen_at
	ready, err := VerifyBinaryManifest(m, root, pol, 9, now.Add(-10*time.Hour), now)
	if err != nil || ready {
		t.Fatalf("expected (false, nil) during soak even when PublishedAt is backdated; got (%v, %v)", ready, err)
	}

	// After 72h from first_seen_at -> ready!
	ready, err = VerifyBinaryManifest(m, root, pol, 9, now.Add(-73*time.Hour), now)
	if err != nil || !ready {
		t.Fatalf("expected (true, nil) after soak period; got (%v, %v)", ready, err)
	}

	// Rollback attack (seq <= currentSeq)
	if _, err := VerifyBinaryManifest(m, root, pol, 10, now.Add(-80*time.Hour), now); err == nil {
		t.Fatalf("expected rollback rejection for seq <= currentSeq")
	}

	// Freeze attack (expired manifest)
	if _, err := VerifyBinaryManifest(m, root, pol, 9, now.Add(-80*time.Hour), now.Add(40*24*time.Hour)); err == nil {
		t.Fatalf("expected expired manifest rejection")
	}

	// Single signature fails 2-of-3
	signBinary(t, m, privs, "m1")
	if _, err := VerifyBinaryManifest(m, root, pol, 9, now.Add(-80*time.Hour), now); err == nil {
		t.Fatalf("expected single signature rejection")
	}

	// Emergency bypass: ignored when disabled
	m.EmergencyBypass = true
	signBinary(t, m, privs, "m1", "m2", "m3")
	ready, err = VerifyBinaryManifest(m, root, pol, 9, now, now)
	if err != nil || ready {
		t.Fatalf("expected emergency bypass ignored when disabled; got (%v, %v)", ready, err)
	}

	// Emergency bypass enabled: 2-of-3 rejected, 3-of-3 accepted immediately
	pol.AllowEmergencyBypass = true
	signBinary(t, m, privs, "m1", "m2")
	ready, err = VerifyBinaryManifest(m, root, pol, 9, now, now)
	if err == nil && ready {
		t.Fatalf("expected 2-of-3 emergency bypass to NOT become ready")
	}
	signBinary(t, m, privs, "m1", "m2", "m3")
	ready, err = VerifyBinaryManifest(m, root, pol, 9, now, now)
	if err != nil || !ready {
		t.Fatalf("expected 3-of-3 emergency bypass ready; got (%v, %v)", ready, err)
	}
}

func TestVerifyArtifactBytes(t *testing.T) {
	data := []byte("hello-nlkfw")
	sum := sha256.Sum256(data)
	art := Artifact{Size: int64(len(data)), SHA256: hex.EncodeToString(sum[:])}
	if err := VerifyArtifactBytes(data, art); err != nil {
		t.Fatalf("expected valid artifact, got %v", err)
	}
	if err := VerifyArtifactBytes([]byte("tampered!!!"), art); err == nil {
		t.Fatalf("expected hash mismatch error")
	}
}

func TestVerifyFeedBundleStrictnessAndDeltaEdgeCases(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	root, privs := buildTestRoot(t, now)
	guard, _ := whitelist.New(whitelist.Config{IncludeLoopback: true})
	pol := FeedPolicy{MaxEntries: 10000, MaxDeltaRatio: 0.5, MaxRegexLen: 256, MaxSignatures: 100}

	signFeed := func(b FeedBundle, keyID string) []byte {
		b.Signatures = nil
		p, err := CanonicalJSONWithoutSignatures(b)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := SignPayload(p, keyID, privs[keyID])
		if err != nil {
			t.Fatal(err)
		}
		b.Signatures = []Signature{sig}
		out, _ := json.Marshal(b)
		return out
	}

	// Bootstrap 0 -> 2 entries succeeds without divide-by-zero
	base := FeedBundle{
		Schema:      FeedSchema,
		FeedName:    "abuse-cidrs",
		Version:     1,
		PublishedAt: now,
		ExpiresAt:   now.Add(24 * time.Hour),
		DenyCIDRs:   []string{"203.0.113.0/24", "198.51.100.5/32"},
		Rules:       []protocol.FeedSignatureRule{{ID: "ssh-1", Service: "sshd", Pattern: "Failed password", Severity: 10}},
	}
	vf, err := VerifyFeedBundle(signFeed(base, "feed-1"), root, guard, pol, 0, 0, now)
	if err != nil || len(vf.DenyCIDRs) != 2 {
		t.Fatalf("expected bootstrap feed pass with 2 CIDRs, got (%v, %v)", vf, err)
	}

	// Delta ratio > 50% rejected
	big := base
	big.Version = 2
	if _, err := VerifyFeedBundle(signFeed(big, "feed-1"), root, guard, pol, 1, 1, now); err == nil {
		t.Fatalf("expected >50%% delta growth rejection (1 -> 2)")
	}

	// Protected CIDR overlap rejected atomically
	badIP := base
	badIP.Version = 3
	badIP.DenyCIDRs = []string{"203.0.113.0/24", "127.0.0.1/32"}
	if _, err := VerifyFeedBundle(signFeed(badIP, "feed-1"), root, guard, pol, 1, 2, now); err == nil {
		t.Fatalf("expected protected IP overlap rejection")
	}

	// Unknown/injected allowlist field MUST be rejected
	injected := []byte(`{"schema":"nlkfw.feed.v1","feed_name":"evil","version":4,"expires_at":"2027-01-01T00:00:00Z","deny_cidrs":["203.0.113.1/32"],"allowlist":["1.2.3.4/32"]}`)
	if _, err := VerifyFeedBundle(injected, root, guard, pol, 1, 1, now); err == nil {
		t.Fatalf("expected injected allowlist field to be rejected")
	}

	// Untrusted key rejected
	if _, err := VerifyFeedBundle(signFeed(base, "m1"), root, guard, pol, 0, 0, now); err == nil {
		t.Fatalf("expected non-delegated key m1 to be rejected on feed channel")
	}

	// Invalid regex rejected
	badRe := base
	badRe.Version = 5
	badRe.Rules = []protocol.FeedSignatureRule{{ID: "bad", Service: "sshd", Pattern: "[unclosed"}}
	if _, err := VerifyFeedBundle(signFeed(badRe, "feed-1"), root, guard, pol, 1, 2, now); err == nil {
		t.Fatalf("expected invalid regex rejection")
	}
}
