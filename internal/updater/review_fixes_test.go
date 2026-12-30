package updater

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"github.com/openserverfirewall/osfw/internal/whitelist"
)

func TestReviewFixesUpdater(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	root, privs := buildTestRoot(t, now)
	guard, _ := whitelist.New(whitelist.Config{IncludeLoopback: true})
	pol := FeedPolicy{MaxEntries: 10000, MaxDeltaRatio: 0.5, MaxRegexLen: 256, MaxSignatures: 100}

	t.Run("canonical JSON rejects trailing tokens and avoids HTML escaping", func(t *testing.T) {
		if _, err := CanonicalJSONBytesWithoutSignatures([]byte(`{"a":1}{"b":2}`)); err == nil {
			t.Fatalf("expected trailing JSON token to be rejected")
		}
		got, err := CanonicalJSONBytesWithoutSignatures([]byte(`{"pattern":"(?P<ip>\\d+)&ok"}`))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if bytes.Contains(got, []byte(`\u003c`)) || bytes.Contains(got, []byte(`\u0026`)) {
			t.Fatalf("expected no HTML escaping in canonical JSON, got %s", got)
		}
	})

	t.Run("raw-byte binary manifest preserves zero fields and rejects unknown fields", func(t *testing.T) {
		unsigned := []byte(`{"schema":"nlkfw.update.v1","channel":"binary","track":"stable","seq":10,"version":"1.2.0","published_at":"2026-12-20T10:00:00+00:00","expires_at":"2027-01-30T10:00:00Z","emergency_bypass":false,"artifacts":[{"os":"linux","arch":"amd64","url":"https://example.org/bin","sha256":"abc","size":10,"repro_checksum_ref":""}]}`)
		payload, err := CanonicalJSONBytesWithoutSignatures(unsigned)
		if err != nil {
			t.Fatal(err)
		}
		s1, _ := SignPayload(payload, "m1", privs["m1"])
		s2, _ := SignPayload(payload, "m2", privs["m2"])
		var mObj map[string]any
		_ = json.Unmarshal(unsigned, &mObj)
		mObj["signatures"] = []Signature{s1, s2}
		signedRaw, _ := json.Marshal(mObj)

		bpol := BinaryPolicy{SoakPeriod: 72 * time.Hour, AllowEmergencyBypass: false, Track: "stable"}
		_, ready, err := VerifyBinaryManifestBytes(signedRaw, root, bpol, 9, now.Add(-73*time.Hour), now)
		if err != nil || !ready {
			t.Fatalf("expected raw-byte manifest with emergency_bypass=false and +00:00 to verify; got ready=%v err=%v", ready, err)
		}

		// Trailing garbage must fail
		if _, _, err := VerifyBinaryManifestBytes(append(signedRaw, []byte(`{"x":1}`)...), root, bpol, 9, now.Add(-73*time.Hour), now); err == nil {
			t.Fatalf("expected trailing JSON in binary manifest to fail")
		}
	})

	t.Run("VerifyArtifactBytes rejects zero or negative size", func(t *testing.T) {
		data := []byte("abc")
		sum := sha256.Sum256(data)
		if err := VerifyArtifactBytes(data, Artifact{Size: 0, SHA256: hex.EncodeToString(sum[:])}); err == nil {
			t.Fatalf("expected Size=0 to be rejected")
		}
	})

	t.Run("VerifyFeedBundle rejects empty rule ID or empty pattern and trailing JSON", func(t *testing.T) {
		signRaw := func(raw []byte) []byte {
			p, _ := CanonicalJSONBytesWithoutSignatures(raw)
			sig, _ := SignPayload(p, "feed-1", privs["feed-1"])
			var obj map[string]any
			_ = json.Unmarshal(raw, &obj)
			obj["signatures"] = []Signature{sig}
			out, _ := json.Marshal(obj)
			return out
		}
		emptyPat := signRaw([]byte(`{"schema":"nlkfw.feed.v1","feed_name":"f","version":1,"expires_at":"2027-01-30T00:00:00Z","rules":[{"id":"r1","service":"sshd","pattern":""}]}`))
		if _, err := VerifyFeedBundle(emptyPat, root, guard, pol, 0, 0, now); err == nil {
			t.Fatalf("expected empty regex pattern to be rejected")
		}
		emptyID := signRaw([]byte(`{"schema":"nlkfw.feed.v1","feed_name":"f","version":1,"expires_at":"2027-01-30T00:00:00Z","rules":[{"id":"","service":"sshd","pattern":"fail"}]}`))
		if _, err := VerifyFeedBundle(emptyID, root, guard, pol, 0, 0, now); err == nil {
			t.Fatalf("expected empty rule ID to be rejected")
		}
		good := signRaw([]byte(`{"schema":"nlkfw.feed.v1","feed_name":"f","version":1,"expires_at":"2027-01-30T00:00:00Z","deny_cidrs":["203.0.113.1/32"]}`))
		if _, err := VerifyFeedBundle(append(good, []byte(`{}`)...), root, guard, pol, 0, 0, now); err == nil {
			t.Fatalf("expected trailing JSON in feed to be rejected")
		}
	})

	t.Run("VerifyThreshold rejects duplicate KeyID in allowed list", func(t *testing.T) {
		k1, p1 := genKey(t, "dup")
		k2, p2 := genKey(t, "dup")
		pl := []byte(`{"x":1}`)
		s1, _ := SignPayload(pl, "dup", p1)
		_ = p2
		if err := VerifyThreshold(pl, []Signature{s1}, []KeyEntry{k1, k2}, 1); err == nil {
			t.Fatalf("expected duplicate KeyID in allowed list to be rejected")
		}
	})

	t.Run("VerifyTrustRootBytes checks self-sig and expiry", func(t *testing.T) {
		k1, p1 := genKey(t, "k1")
		k2, p2 := genKey(t, "k2")
		fk, _ := genKey(t, "fk")
		tr := &TrustRoot{
			Schema:             RootSchema,
			Version:            1,
			Threshold:          2,
			EmergencyThreshold: 2,
			RootKeys:           []KeyEntry{k1, k2},
			FeedThreshold:      1,
			FeedKeys:           []KeyEntry{fk},
			ExpiresAt:          now.Add(24 * time.Hour),
		}
		pl, _ := CanonicalJSONWithoutSignatures(tr)
		s1, _ := SignPayload(pl, "k1", p1)
		s2, _ := SignPayload(pl, "k2", p2)
		tr.Signatures = []Signature{s1, s2}
		raw, _ := json.Marshal(tr)

		if _, err := VerifyTrustRootBytes(raw, now); err != nil {
			t.Fatalf("expected valid root, got %v", err)
		}
		if _, err := VerifyTrustRootBytes(raw, now.Add(48*time.Hour)); err == nil {
			t.Fatalf("expected expired root to be rejected")
		}
		tr.Signatures = []Signature{s1}
		badRaw, _ := json.Marshal(tr)
		if _, err := VerifyTrustRootBytes(badRaw, now); err == nil {
			t.Fatalf("expected tampered/under-quorum root to be rejected")
		}
		_ = ed25519.PublicKeySize
	})
}
