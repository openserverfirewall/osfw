package reputation

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"
)

// DefaultRBLZones lists well-known public email/host IP reputation DNSBL zones.
var DefaultRBLZones = []string{
	"zen.spamhaus.org",
	"b.barracudacentral.org",
	"bl.spamcop.net",
	"dnsbl.sorbs.net",
}

// LookupFunc resolves an RBL query hostname to A-record strings (injectable for testing).
type LookupFunc func(ctx context.Context, host string) ([]string, error)

func defaultLookup(ctx context.Context, host string) ([]string, error) {
	return net.DefaultResolver.LookupHost(ctx, host)
}

// ZoneStatus describes one RBL lookup outcome.
type ZoneStatus struct {
	Zone   string   `json:"zone"`
	Listed bool     `json:"listed"`
	Codes  []string `json:"codes,omitempty"`
	Error  string   `json:"error,omitempty"`
}

// Report aggregates DNSBL listing status for a server's public IPv4 address.
type Report struct {
	IP     string       `json:"ip"`
	Listed bool         `json:"listed"`
	Zones  []ZoneStatus `json:"zones"`
}

func reverseIPv4(a netip.Addr) string {
	b := a.As4()
	return fmt.Sprintf("%d.%d.%d.%d", b[3], b[2], b[1], b[0])
}

// isDNSBLErrorCode filters out Spamhaus/DNSBL policy & rate-limit return codes (127.255.255.x)
// so shared/open resolver throttling is NEVER misreported as a real blacklist hit.
func isDNSBLErrorCode(ipStr string) bool {
	return strings.HasPrefix(ipStr, "127.255.255.")
}

// CheckIPv4 checks ip against the provided DNSBL zones (defaults to DefaultRBLZones).
func CheckIPv4(ctx context.Context, ip netip.Addr, zones []string, lookup LookupFunc) (Report, error) {
	if !ip.IsValid() {
		return Report{}, fmt.Errorf("invalid IP address")
	}
	u := ip.Unmap()
	if !u.Is4() {
		return Report{}, fmt.Errorf("DNSBL check currently supports IPv4 addresses only (got %s)", u)
	}
	if u.IsPrivate() || u.IsLoopback() || u.IsUnspecified() || u.IsLinkLocalUnicast() {
		return Report{}, fmt.Errorf("cannot check non-public IPv4 address %s against RBLs", u)
	}
	if len(zones) == 0 {
		zones = DefaultRBLZones
	}
	if lookup == nil {
		lookup = defaultLookup
	}
	rev := reverseIPv4(u)
	rep := Report{IP: u.String()}
	for _, z := range zones {
		zone := strings.Trim(strings.ToLower(strings.TrimSpace(z)), ".")
		if zone == "" {
			continue
		}
		qctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		addrs, err := lookup(qctx, rev+"."+zone)
		cancel()
		zs := ZoneStatus{Zone: zone}
		if err != nil {
			// NXDOMAIN simply means not listed; keep error quiet unless clearly unexpected.
			rep.Zones = append(rep.Zones, zs)
			continue
		}
		for _, a := range addrs {
			if isDNSBLErrorCode(a) {
				zs.Error = "resolver error/rate-limit code " + a
				continue
			}
			if strings.HasPrefix(a, "127.") {
				zs.Listed = true
				zs.Codes = append(zs.Codes, a)
			}
		}
		if zs.Listed {
			rep.Listed = true
		}
		rep.Zones = append(rep.Zones, zs)
	}
	return rep, nil
}
