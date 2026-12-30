package linuxfw

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/openserverfirewall/osfw/pkg/protocol"
)

// CmdRunner executes a binary directly with arg array (never via shell).
type CmdRunner func(ctx context.Context, bin string, args ...string) (string, error)

func defaultExecRunner(ctx context.Context, bin string, args ...string) (string, error) {
	out, err := exec.CommandContext(ctx, bin, args...).CombinedOutput()
	return string(out), err
}

func sanitizeReason(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r < 32 || r == 127 || r == ';' || r == '|' || r == '`' || r == '$' {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
	}
	res := strings.TrimSpace(b.String())
	if len(res) > 120 {
		res = res[:120]
	}
	if res == "" {
		res = "nlkfw"
	}
	return res
}

// CsfDriver coordinates bans with an existing CSF installation during transition.
type CsfDriver struct {
	mu       sync.Mutex
	csfBin   string
	lockFile string
	runner   CmdRunner
	active   map[netip.Prefix]protocol.BanRequest
}

func NewCsfDriver(csfBin, lockFile string, runner CmdRunner) *CsfDriver {
	if csfBin == "" {
		csfBin = "/usr/sbin/csf"
	}
	if lockFile == "" {
		lockFile = "/var/lib/csf/lock"
	}
	if runner == nil {
		runner = defaultExecRunner
	}
	return &CsfDriver{
		csfBin:   csfBin,
		lockFile: lockFile,
		runner:   runner,
		active:   make(map[netip.Prefix]protocol.BanRequest),
	}
}

func (d *CsfDriver) Name() string { return "csf_coexist" }

func (d *CsfDriver) runWithBackoff(ctx context.Context, args ...string) (string, error) {
	backoff := 20 * time.Millisecond
	var lastErr error
	for attempt := 0; attempt < 5; attempt++ {
		out, err := d.runner(ctx, d.csfBin, args...)
		if err == nil {
			return out, nil
		}
		lastErr = err
		if !strings.Contains(strings.ToLower(err.Error()+out), "lock") {
			return out, err
		}
		select {
		case <-ctx.Done():
			return out, ctx.Err()
		case <-time.After(backoff):
			backoff *= 2
		}
	}
	return "", fmt.Errorf("csf lock contention persisted: %w", lastErr)
}

func (d *CsfDriver) EnsureReady(ctx context.Context) error {
	_, err := d.runWithBackoff(ctx, "-v")
	return err
}

func (d *CsfDriver) ApplyBatch(ctx context.Context, add []protocol.BanRequest, remove []netip.Prefix) error {
	for _, br := range add {
		n, err := br.Normalize()
		if err != nil {
			return err
		}
		target := formatElem(n.Target)
		reason := sanitizeReason(n.Reason)
		if n.Duration > 0 {
			secsNum := int64(n.Duration / time.Second)
			if secsNum < 1 {
				secsNum = 1
			}
			secs := strconv.FormatInt(secsNum, 10)
			if _, err := d.runWithBackoff(ctx, "-td", target, secs, reason); err != nil {
				return err
			}
		} else {
			if _, err := d.runWithBackoff(ctx, "-d", target, reason); err != nil {
				return err
			}
		}
		d.mu.Lock()
		d.active[n.Target] = n
		d.mu.Unlock()
	}
	for _, p := range remove {
		cp, err := protocol.CanonicalPrefix(p)
		if err != nil {
			return err
		}
		target := formatElem(cp)
		if out, err := d.runWithBackoff(ctx, "-tr", target); err != nil && !strings.Contains(strings.ToLower(out+err.Error()), "not found") {
			return fmt.Errorf("csf -tr %s failed: %w", target, err)
		}
		if out, err := d.runWithBackoff(ctx, "-dr", target); err != nil && !strings.Contains(strings.ToLower(out+err.Error()), "not found") {
			return fmt.Errorf("csf -dr %s failed: %w", target, err)
		}
		d.mu.Lock()
		delete(d.active, cp)
		d.mu.Unlock()
	}
	return nil
}

func (d *CsfDriver) SyncFeedSet(context.Context, string, []netip.Prefix) error {
	return nil
}

func (d *CsfDriver) SyncPolicy(context.Context, []byte) error { return nil }

func (d *CsfDriver) ListActive(context.Context) ([]protocol.BanRequest, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]protocol.BanRequest, 0, len(d.active))
	for _, r := range d.active {
		out = append(out, r)
	}
	return out, nil
}

func (d *CsfDriver) HealthCheck(ctx context.Context) error {
	return d.EnsureReady(ctx)
}

func (d *CsfDriver) Rollback(context.Context, []byte) error {
	return fmt.Errorf("rollback is not supported in csf_coexist mode")
}

// CheckCsgetStatus checks whether CSF's unauthenticated auto-updater `csget` is present.
// Read-only: never modifies CSF files silently.
func CheckCsgetStatus(csfDir string) (active bool, warning string) {
	candidates := []string{
		filepath.Join(csfDir, "csget"),
		"/etc/cron.d/csget",
	}
	for _, p := range candidates {
		if _, err := os.Stat(p); err == nil {
			return true, fmt.Sprintf("CSF auto-updater detected at %s; consider disabling it in favor of M-of-N signed nlkfw updates", p)
		}
	}
	return false, ""
}
