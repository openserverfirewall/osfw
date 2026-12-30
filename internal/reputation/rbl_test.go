package reputation

import (
	"context"
	"errors"
	"net/netip"
	"testing"
)

func TestCheckIPv4RBLAndSpamhausErrorCodeGuard(t *testing.T) {
	// Private IP must be rejected.
	if _, err := CheckIPv4(context.Background(), netip.MustParseAddr("192.168.1.5"), nil, nil); err == nil {
		t.Fatalf("expected private IP rejected")
	}

	fake := func(_ context.Context, host string) ([]string, error) {
		switch host {
		case "5.113.0.203.zen.spamhaus.org":
			// Spamhaus open-resolver error code MUST NOT be flagged as blacklisted!
			return []string{"127.255.255.254"}, nil
		case "5.113.0.203.bl.spamcop.net":
			return []string{"127.0.0.2"}, nil
		default:
			return nil, errors.New("nxdomain")
		}
	}
	rep, err := CheckIPv4(context.Background(), netip.MustParseAddr("203.0.113.5"), DefaultRBLZones, fake)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Listed {
		t.Fatalf("expected overall Listed=true due to spamcop hit, got %+v", rep)
	}
	for _, z := range rep.Zones {
		if z.Zone == "zen.spamhaus.org" && z.Listed {
			t.Fatalf("Spamhaus 127.255.255.254 error code must NOT count as listed: %+v", z)
		}
		if z.Zone == "bl.spamcop.net" && !z.Listed {
			t.Fatalf("expected bl.spamcop.net listed: %+v", z)
		}
	}
}
