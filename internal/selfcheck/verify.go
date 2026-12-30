package selfcheck

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/openserverfirewall/osfw/internal/audit"
)

// Item represents one self-security integrity check for the OSFW binary and runtime files.
type Item struct {
	ID     string `json:"id"`
	Status string `json:"status"` // "pass" | "warn" | "fail"
	Detail string `json:"detail"`
	Fix    string `json:"fix,omitempty"`
}

// Report aggregates OSFW's own integrity and permission posture.
type Report struct {
	OK     bool   `json:"ok"`
	Passed int    `json:"passed"`
	Warns  int    `json:"warns"`
	Failed int    `json:"failed"`
	Items  []Item `json:"items"`
}

// Options configures paths checked by Verify.
type Options struct {
	ExecutablePath string
	ConfigPath     string
	StatePath      string
	AuditPath      string
}

func checkInsecureDir(p string) bool {
	norm := strings.ToLower(filepath.ToSlash(p))
	return strings.HasPrefix(norm, "/tmp/") || strings.HasPrefix(norm, "/var/tmp/") || strings.HasPrefix(norm, "/dev/shm/")
}

// Verify inspects OSFW's executable location, file permissions, and SHA-256 audit chain integrity.
func Verify(opts Options) Report {
	var rep Report
	add := func(it Item) {
		rep.Items = append(rep.Items, it)
		switch it.Status {
		case "pass":
			rep.Passed++
		case "warn":
			rep.Warns++
		case "fail":
			rep.Failed++
		}
	}

	exe := opts.ExecutablePath
	if exe == "" {
		if e, err := os.Executable(); err == nil {
			exe = e
		}
	}
	if exe != "" {
		if checkInsecureDir(exe) {
			add(Item{ID: "bin-location", Status: "fail", Detail: "Binary is running from temporary directory: " + exe, Fix: "Install osfw into /usr/local/bin or /usr/sbin (root-owned)."})
		} else {
			add(Item{ID: "bin-location", Status: "pass", Detail: "Executable path looks safe: " + exe})
		}
	}

	checkPerm := func(id, path string, maxOtherPerm os.FileMode) {
		if path == "" {
			return
		}
		fi, err := os.Stat(path)
		if err != nil {
			add(Item{ID: id, Status: "warn", Detail: fmt.Sprintf("File not found: %s", path)})
			return
		}
		if runtime.GOOS == "windows" {
			add(Item{ID: id, Status: "pass", Detail: fmt.Sprintf("Exists: %s (verify NTFS ACL via icacls)", path)})
			return
		}
		mode := fi.Mode().Perm()
		if mode&0o002 != 0 {
			add(Item{ID: id, Status: "fail", Detail: fmt.Sprintf("World-writable (%04o): %s", mode, path), Fix: "chmod 600 " + path})
			return
		}
		if maxOtherPerm == 0 && mode&0o077 != 0 {
			add(Item{ID: id, Status: "warn", Detail: fmt.Sprintf("Overly permissive (%04o): %s", mode, path), Fix: "chmod 600 " + path})
			return
		}
		add(Item{ID: id, Status: "pass", Detail: fmt.Sprintf("Permissions OK (%04o): %s", mode, path)})
	}

	checkPerm("config-perm", opts.ConfigPath, 0o000)
	checkPerm("state-perm", opts.StatePath, 0o000)

	if opts.AuditPath != "" {
		if _, err := os.Stat(opts.AuditPath); err != nil {
			add(Item{ID: "audit-chain", Status: "warn", Detail: "Audit log not found: " + opts.AuditPath})
		} else {
			n, err := audit.Verify(opts.AuditPath)
			if err != nil {
				add(Item{ID: "audit-chain", Status: "fail", Detail: "SHA-256 audit chain TAMPERED/INVALID: " + err.Error(), Fix: "Investigate immediately; preserve file for forensics."})
			} else {
				add(Item{ID: "audit-chain", Status: "pass", Detail: fmt.Sprintf("SHA-256 audit chain verified (%d entries)", n)})
			}
		}
	}

	rep.OK = rep.Failed == 0
	return rep
}
