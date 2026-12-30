package correlate

import (
	"math"
	"net/netip"
	"time"
)

type subnetState struct {
	score    float64
	lastSeen time.Time
	ips      map[netip.Addr]struct{}
	banned   bool
}

func subnetPrefix(addr netip.Addr) netip.Prefix {
	u := addr.Unmap()
	if u.Is4() {
		return netip.PrefixFrom(u, 24).Masked()
	}
	return netip.PrefixFrom(u, 64).Masked()
}

func decayScore(score float64, elapsed, halfLife time.Duration) float64 {
	if score <= 0 || elapsed <= 0 || halfLife <= 0 {
		return score
	}
	return score * math.Pow(0.5, elapsed.Seconds()/halfLife.Seconds())
}
