package linuxfw

import (
	"net/netip"
	"strings"
)

// DefaultK8sProtectedCIDRs returns standard Rancher/RKE2/K3s internal CIDRs that must never be blocked.
func DefaultK8sProtectedCIDRs() []netip.Prefix {
	return []netip.Prefix{
		netip.MustParsePrefix("10.42.0.0/16"),
		netip.MustParsePrefix("10.43.0.0/16"),
		netip.MustParsePrefix("172.16.0.0/12"),
	}
}

// IsProtectedCNIInterface identifies Kubernetes/overlay/loopback interfaces excluded from filtering.
func IsProtectedCNIInterface(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	switch {
	case n == "lo", n == "cni0", n == "kube-ipvs0":
		return true
	case strings.HasPrefix(n, "flannel."),
		strings.HasPrefix(n, "cali"),
		strings.HasPrefix(n, "cilium_"):
		return true
	default:
		return false
	}
}
