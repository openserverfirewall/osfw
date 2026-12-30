package protocol

import (
	"net/netip"
	"testing"
)

func TestDirectionValid(t *testing.T) {
	if !DirectionBoth.Valid() {
		t.Fatalf("expected DirectionBoth to be valid")
	}
	if !DirectionInbound.Valid() {
		t.Fatalf("expected DirectionInbound to be valid")
	}
	if Direction("invalid").Valid() {
		t.Fatalf("expected invalid direction to be rejected")
	}
}

func TestBanRequestNormalize(t *testing.T) {
	t.Run("defaults direction to both", func(t *testing.T) {
		req := BanRequest{Target: netip.MustParsePrefix("203.0.113.5/32")}
		got, err := req.Normalize()
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got.Direction != DirectionBoth {
			t.Fatalf("expected direction %q, got %q", DirectionBoth, got.Direction)
		}
	})

	t.Run("canonicalizes IPv4-mapped IPv6 prefix", func(t *testing.T) {
		req := BanRequest{Target: netip.MustParsePrefix("::ffff:203.0.113.5/128")}
		got, err := req.Normalize()
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := netip.MustParsePrefix("203.0.113.5/32")
		if got.Target != want {
			t.Fatalf("expected target %s, got %s", want, got.Target)
		}
	})

	t.Run("canonicalizes host bits in prefix", func(t *testing.T) {
		req := BanRequest{Target: netip.MustParsePrefix("203.0.113.77/24")}
		got, err := req.Normalize()
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := netip.MustParsePrefix("203.0.113.0/24")
		if got.Target != want {
			t.Fatalf("expected masked target %s, got %s", want, got.Target)
		}
	})

	t.Run("rejects invalid direction", func(t *testing.T) {
		req := BanRequest{
			Target:    netip.MustParsePrefix("203.0.113.5/32"),
			Direction: "outbound",
		}
		if _, err := req.Normalize(); err == nil {
			t.Fatalf("expected error for invalid direction")
		}
	})

	t.Run("rejects zero target", func(t *testing.T) {
		if _, err := (BanRequest{}).Normalize(); err == nil {
			t.Fatalf("expected error for zero target")
		}
	})
}
