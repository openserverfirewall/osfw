package updater

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"testing"
	"time"
)

func genKey(t *testing.T, id string) (KeyEntry, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return KeyEntry{KeyID: id, PublicKey: base64.StdEncoding.EncodeToString(pub)}, priv
}

func TestCanonicalJSONDeterministicAcrossKeyOrder(t *testing.T) {
	rawA := []byte("{\n  \"z\": 1,\n  \"a\": {\"d\": true, \"b\": \"hi\"},\n  \"signatures\": [{\"key_id\":\"x\"}]\n}")
	rawB := []byte(`{"a":{"b":"hi","d":true},"z":1}`)

	ca, err := CanonicalJSONBytesWithoutSignatures(rawA)
	if err != nil {
		t.Fatalf("canonical A failed: %v", err)
	}
	cb, err := CanonicalJSONBytesWithoutSignatures(rawB)
	if err != nil {
		t.Fatalf("canonical B failed: %v", err)
	}
	if !bytes.Equal(ca, cb) {
		t.Fatalf("expected identical canonical JSON:\nA=%s\nB=%s", ca, cb)
	}
}

func TestVerifyThresholdRejectsDuplicateAndSingleKey(t *testing.T) {
	ka, privA := genKey(t, "maintainer-a")
	kb, privB := genKey(t, "maintainer-b")
	kc, _ := genKey(t, "maintainer-c")
	allowed := []KeyEntry{ka, kb, kc}

	payload := []byte(`{"seq":1,"version":"1.0.0"}`)
	sigA, _ := SignPayload(payload, "maintainer-a", privA)
	sigB, _ := SignPayload(payload, "maintainer-b", privB)

	// Valid 2-of-3
	if err := VerifyThreshold(payload, []Signature{sigA, sigB}, allowed, 2); err != nil {
		t.Fatalf("expected 2-of-3 to pass, got %v", err)
	}

	// Duplicate key_id inflation must fail 2-of-3
	if err := VerifyThreshold(payload, []Signature{sigA, sigA}, allowed, 2); err == nil {
		t.Fatalf("duplicate key_id must NOT satisfy 2-of-3 threshold")
	}

	// Single signature must fail 2-of-3
	if err := VerifyThreshold(payload, []Signature{sigA}, allowed, 2); err == nil {
		t.Fatalf("single signature must NOT satisfy 2-of-3 threshold")
	}
}

func TestRotateTrustRoot(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	k1, p1 := genKey(t, "k1")
	k2, p2 := genKey(t, "k2")
	k3, p3 := genKey(t, "k3")
	fk, _ := genKey(t, "feed-1")

	v1 := &TrustRoot{
		Schema:             "nlkfw.root.v1",
		Version:            1,
		Threshold:          2,
		EmergencyThreshold: 3,
		RootKeys:           []KeyEntry{k1, k2, k3},
		FeedThreshold:      1,
		FeedKeys:           []KeyEntry{fk},
		ExpiresAt:          now.Add(90 * 24 * time.Hour),
	}
	v1Payload, _ := CanonicalJSONWithoutSignatures(v1)
	s1a, _ := SignPayload(v1Payload, "k1", p1)
	s1b, _ := SignPayload(v1Payload, "k2", p2)
	v1.Signatures = []Signature{s1a, s1b}

	// Rotate to v2 signed by both v1 (k1,k2) and new keys (k2,k3)
	v2 := &TrustRoot{
		Schema:             "nlkfw.root.v1",
		Version:            2,
		Threshold:          2,
		EmergencyThreshold: 2,
		RootKeys:           []KeyEntry{k2, k3},
		FeedThreshold:      1,
		FeedKeys:           []KeyEntry{fk},
		ExpiresAt:          now.Add(180 * 24 * time.Hour),
	}
	v2Payload, _ := CanonicalJSONWithoutSignatures(v2)
	s2a, _ := SignPayload(v2Payload, "k1", p1)
	s2b, _ := SignPayload(v2Payload, "k2", p2)
	s2c, _ := SignPayload(v2Payload, "k3", p3)
	v2.Signatures = []Signature{s2a, s2b, s2c}

	if err := RotateTrustRoot(v1, v2, now); err != nil {
		t.Fatalf("expected valid rotation v1->v2, got %v", err)
	}
	// Downgrade v2->v1 must fail
	if err := RotateTrustRoot(v2, v1, now); err == nil {
		t.Fatalf("expected downgrade v2->v1 to fail")
	}
	// Expired root must fail
	if err := RotateTrustRoot(v1, v2, now.Add(200*24*time.Hour)); err == nil {
		t.Fatalf("expected expired next root to fail")
	}
}
