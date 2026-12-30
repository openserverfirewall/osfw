package tlscheck

import (
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"
)

// CertReport describes the TLS certificate and negotiated protocol status of an endpoint.
type CertReport struct {
	Target        string    `json:"target"`
	ServerName    string    `json:"server_name"`
	TLSVersion    string    `json:"tls_version"`
	Issuer        string    `json:"issuer"`
	NotAfter      time.Time `json:"not_after"`
	DaysRemaining int       `json:"days_remaining"`
	Severity      string    `json:"severity"` // ok | warn | high | critical
	Message       string    `json:"message"`
}

// ExposedPort reports a sensitive service listening on a wildcard (public) interface.
type ExposedPort struct {
	Addr     netip.Addr `json:"addr"`
	Port     int        `json:"port"`
	Service  string     `json:"service"`
	Severity string     `json:"severity"`
	Advice   string     `json:"advice"`
}

var sensitivePorts = map[int]struct {
	Service  string
	Severity string
	Advice   string
}{
	2375:  {Service: "Docker API (unencrypted)", Severity: "critical", Advice: "Disable TCP 2375 or enforce mTLS on 2376"},
	3306:  {Service: "MySQL / MariaDB", Severity: "high", Advice: "Bind to 127.0.0.1 or restrict with firewall allowlist"},
	5432:  {Service: "PostgreSQL", Severity: "high", Advice: "Bind to localhost or internal VPC subnet"},
	6379:  {Service: "Redis", Severity: "critical", Advice: "Bind to 127.0.0.1 and require AUTH/ACL"},
	9200:  {Service: "Elasticsearch", Severity: "high", Advice: "Restrict to private network and enable TLS/auth"},
	11211: {Service: "Memcached", Severity: "critical", Advice: "Bind to 127.0.0.1 (UDP amplification risk)"},
	27017: {Service: "MongoDB", Severity: "critical", Advice: "Bind to 127.0.0.1 and enable SCRAM auth"},
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS10:
		return "TLS 1.0"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

// InspectTLS connects to addr (host:port) and checks certificate expiry and protocol version.
func InspectTLS(addr, serverName string, timeout time.Duration) (CertReport, error) {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	if serverName == "" {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			host = addr
			addr = net.JoinHostPort(addr, "443")
		}
		serverName = host
	}
	dialer := &net.Dialer{Timeout: timeout}
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{
		ServerName: serverName,
		MinVersion: tls.VersionTLS10, // inspect legacy servers accurately
	})
	if err != nil {
		return CertReport{}, err
	}
	defer conn.Close()

	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return CertReport{}, fmt.Errorf("no peer certificate presented by %s", addr)
	}
	leaf := state.PeerCertificates[0]
	days := int(time.Until(leaf.NotAfter).Hours() / 24)
	sev := "ok"
	msg := "certificate and TLS version look healthy"
	if state.Version < tls.VersionTLS12 {
		sev = "critical"
		msg = "deprecated protocol negotiated (< TLS 1.2)"
	} else if days < 0 {
		sev = "critical"
		msg = "certificate has expired"
	} else if days <= 7 {
		sev = "critical"
		msg = "certificate expires within 7 days"
	} else if days <= 14 {
		sev = "high"
		msg = "certificate expires within 14 days"
	} else if days <= 30 {
		sev = "warn"
		msg = "certificate expires within 30 days"
	}
	return CertReport{
		Target:        addr,
		ServerName:    serverName,
		TLSVersion:    tlsVersionName(state.Version),
		Issuer:        leaf.Issuer.CommonName,
		NotAfter:      leaf.NotAfter.UTC(),
		DaysRemaining: days,
		Severity:      sev,
		Message:       msg,
	}, nil
}

func parseProcAddr(ep string, isIPv6 bool) (netip.Addr, int, bool) {
	colon := strings.IndexByte(ep, ':')
	if colon <= 0 || colon >= len(ep)-1 {
		return netip.Addr{}, 0, false
	}
	raw, err := hex.DecodeString(ep[:colon])
	if err != nil {
		return netip.Addr{}, 0, false
	}
	port, err := strconv.ParseUint(ep[colon+1:], 16, 16)
	if err != nil {
		return netip.Addr{}, 0, false
	}
	if !isIPv6 {
		if len(raw) != 4 {
			return netip.Addr{}, 0, false
		}
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], binary.BigEndian.Uint32(raw))
		return netip.AddrFrom4(b), int(port), true
	}
	if len(raw) != 16 {
		return netip.Addr{}, 0, false
	}
	var b [16]byte
	for i := 0; i < 16; i += 4 {
		binary.LittleEndian.PutUint32(b[i:i+4], binary.BigEndian.Uint32(raw[i:i+4]))
	}
	return netip.AddrFrom16(b).Unmap(), int(port), true
}

// InspectProcNetListeners flags sensitive database/cache/Docker ports bound to wildcard addresses.
func InspectProcNetListeners(content string, isIPv6 bool) []ExposedPort {
	var out []ExposedPort
	for _, line := range strings.Split(content, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 || fields[0] == "sl" || fields[3] != "0A" { // 0A = TCP_LISTEN
			continue
		}
		addr, port, ok := parseProcAddr(fields[1], isIPv6)
		if !ok || !addr.IsUnspecified() {
			continue
		}
		if meta, bad := sensitivePorts[port]; bad {
			out = append(out, ExposedPort{
				Addr:     addr,
				Port:     port,
				Service:  meta.Service,
				Severity: meta.Severity,
				Advice:   meta.Advice,
			})
		}
	}
	return out
}

// ScanLiveExposedPorts checks /proc/net/tcp and /proc/net/tcp6 safely (empty on non-Linux).
func ScanLiveExposedPorts() []ExposedPort {
	var out []ExposedPort
	if raw, err := os.ReadFile("/proc/net/tcp"); err == nil {
		out = append(out, InspectProcNetListeners(string(raw), false)...)
	}
	if raw, err := os.ReadFile("/proc/net/tcp6"); err == nil {
		out = append(out, InspectProcNetListeners(string(raw), true)...)
	}
	return out
}
