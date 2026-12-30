package containercheck

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// Finding reports a single container runtime hardening issue.
type Finding struct {
	Container string `json:"container"`
	Image     string `json:"image"`
	Severity  string `json:"severity"` // critical | high | medium
	Rule      string `json:"rule"`
	Detail    string `json:"detail"`
	Fix       string `json:"fix"`
}

type inspectEntry struct {
	Name   string `json:"Name"`
	Config struct {
		Image string `json:"Image"`
		User  string `json:"User"`
	} `json:"Config"`
	HostConfig struct {
		Privileged  bool     `json:"Privileged"`
		NetworkMode string   `json:"NetworkMode"`
		PidMode     string   `json:"PidMode"`
		CapAdd      []string `json:"CapAdd"`
		PortBindings map[string][]struct {
			HostIP   string `json:"HostIp"`
			HostPort string `json:"HostPort"`
		} `json:"PortBindings"`
	} `json:"HostConfig"`
	Mounts []struct {
		Source      string `json:"Source"`
		Destination string `json:"Destination"`
		RW          bool   `json:"RW"`
	} `json:"Mounts"`
}

var dangerousCaps = map[string]bool{
	"SYS_ADMIN":       true,
	"NET_ADMIN":       true,
	"SYS_PTRACE":      true,
	"DAC_READ_SEARCH": true,
	"ALL":             true,
}

var sensitiveHostPorts = map[int]string{
	2375:  "Docker API",
	3306:  "MySQL/MariaDB",
	5432:  "PostgreSQL",
	6379:  "Redis",
	9200:  "Elasticsearch",
	11211: "Memcached",
	27017: "MongoDB",
}

// AnalyzeInspectJSON inspects `docker inspect` JSON array output for high-risk configurations.
func AnalyzeInspectJSON(raw []byte) ([]Finding, error) {
	var items []inspectEntry
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, fmt.Errorf("parse docker inspect json: %w", err)
	}
	var out []Finding
	for _, it := range items {
		name := strings.TrimPrefix(it.Name, "/")
		img := it.Config.Image
		if it.HostConfig.Privileged {
			out = append(out, Finding{
				Container: name, Image: img, Severity: "critical", Rule: "privileged",
				Detail: "container runs in privileged mode (host escape risk)",
				Fix:    "Remove --privileged and grant only required Linux capabilities",
			})
		}
		if strings.EqualFold(it.HostConfig.NetworkMode, "host") {
			out = append(out, Finding{
				Container: name, Image: img, Severity: "high", Rule: "host_network",
				Detail: "container shares host network namespace",
				Fix:    "Use an isolated Docker bridge network and publish only needed ports",
			})
		}
		if strings.EqualFold(it.HostConfig.PidMode, "host") {
			out = append(out, Finding{
				Container: name, Image: img, Severity: "critical", Rule: "host_pid",
				Detail: "container shares host PID namespace",
				Fix:    "Remove --pid=host unless strictly required for node monitoring",
			})
		}
		u := strings.TrimSpace(it.Config.User)
		if u == "" || u == "0" || strings.HasPrefix(u, "0:") || strings.EqualFold(u, "root") {
			out = append(out, Finding{
				Container: name, Image: img, Severity: "medium", Rule: "runs_as_root",
				Detail: "container defaults to root user",
				Fix:    "Set a non-root USER in Dockerfile or compose user: directive",
			})
		}
		for _, capName := range it.HostConfig.CapAdd {
			c := strings.ToUpper(strings.TrimPrefix(capName, "CAP_"))
			if dangerousCaps[c] {
				out = append(out, Finding{
					Container: name, Image: img, Severity: "high", Rule: "dangerous_cap",
					Detail: fmt.Sprintf("dangerous capability added: %s", c),
					Fix:    "Drop unnecessary capabilities with cap_drop: [ALL]",
				})
			}
		}
		for _, m := range it.Mounts {
			if strings.Contains(m.Source, "docker.sock") || strings.Contains(m.Destination, "docker.sock") {
				sev := "high"
				if m.RW {
					sev = "critical"
				}
				out = append(out, Finding{
					Container: name, Image: img, Severity: sev, Rule: "docker_sock_mount",
					Detail: fmt.Sprintf("docker.sock mounted (%s -> %s, rw=%v)", m.Source, m.Destination, m.RW),
					Fix:    "Use a read-only docker-socket-proxy instead of mounting docker.sock directly",
				})
			}
		}
		for _, bindings := range it.HostConfig.PortBindings {
			for _, b := range bindings {
				hip := strings.TrimSpace(b.HostIP)
				if hip != "" && hip != "0.0.0.0" && hip != "::" {
					continue
				}
				p, err := strconv.Atoi(b.HostPort)
				if err != nil {
					continue
				}
				if svc, bad := sensitiveHostPorts[p]; bad {
					out = append(out, Finding{
						Container: name, Image: img, Severity: "high", Rule: "exposed_db_port",
						Detail: fmt.Sprintf("sensitive port %d (%s) bound to all interfaces", p, svc),
						Fix:    fmt.Sprintf("Bind to 127.0.0.1:%d:%d instead of wildcard", p, p),
					})
				}
			}
		}
	}
	return out, nil
}

// ScanLive inspects running Docker containers if the docker CLI is available.
func ScanLive(ctx context.Context) ([]Finding, bool, error) {
	if _, err := exec.LookPath("docker"); err != nil {
		return nil, false, nil
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	idsOut, err := exec.CommandContext(cctx, "docker", "ps", "-q").Output()
	if err != nil {
		return nil, true, err
	}
	ids := strings.Fields(string(idsOut))
	if len(ids) == 0 {
		return nil, true, nil
	}
	args := append([]string{"inspect"}, ids...)
	inspOut, err := exec.CommandContext(cctx, "docker", args...).Output()
	if err != nil {
		return nil, true, err
	}
	finds, err := AnalyzeInspectJSON(inspOut)
	return finds, true, err
}
