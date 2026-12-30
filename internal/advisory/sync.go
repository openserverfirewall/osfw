package advisory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/openserverfirewall/osfw/internal/updater"
)

const maxAdvisoryFeedBytes = 10 * 1024 * 1024 // 10 MiB

// LoadAdvisoryFeedFile reads and strictly validates a local trustwall.advisory.v1 JSON file.
func LoadAdvisoryFeedFile(path string) (*LoadedFeed, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read advisory feed %q: %w", path, err)
	}
	if len(raw) > maxAdvisoryFeedBytes {
		return nil, fmt.Errorf("advisory feed exceeds %d bytes", maxAdvisoryFeedBytes)
	}
	return LoadAdvisoryFeedJSON(raw)
}

// FetchSignedAdvisoryFeed downloads an HTTPS advisory feed, verifies its M-of-N Ed25519 trust-root
// signature if root != nil, strictly validates all RE2/CVE entries, and atomically writes the cache.
func FetchSignedAdvisoryFeed(ctx context.Context, rawURL, cachePath string, root *updater.TrustRoot, client *http.Client) (*LoadedFeed, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, errors.New("advisory feed URL must use https://")
	}
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch advisory feed failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("advisory feed server returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAdvisoryFeedBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxAdvisoryFeedBytes {
		return nil, fmt.Errorf("advisory feed exceeds %d bytes", maxAdvisoryFeedBytes)
	}
	if root != nil {
		var err error
		body, err = verifyAndUnwrapAdvisoryEnvelope(body, root)
		if err != nil {
			return nil, fmt.Errorf("advisory feed signature rejected: %w", err)
		}
	}
	feed, err := LoadAdvisoryFeedJSON(body)
	if err != nil {
		return nil, err
	}
	if cachePath != "" {
		if err := atomicWriteFile(cachePath, body, 0o600); err != nil {
			return nil, fmt.Errorf("write advisory cache failed: %w", err)
		}
	}
	return feed, nil
}

func verifyAndUnwrapAdvisoryEnvelope(raw []byte, root *updater.TrustRoot) ([]byte, error) {
	var env struct {
		Signatures []updater.Signature `json:"signatures"`
		Payload    json.RawMessage     `json:"payload"`
		ExpiresAt  *time.Time          `json:"expires_at"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, err
	}
	if env.ExpiresAt != nil && !env.ExpiresAt.After(time.Now().UTC()) {
		return nil, fmt.Errorf("advisory feed expired at %s", env.ExpiresAt.Format(time.RFC3339))
	}
	canon, err := updater.CanonicalJSONBytesWithoutSignatures(raw)
	if err != nil {
		return nil, err
	}
	if err := updater.VerifyThreshold(canon, env.Signatures, root.FeedKeys, root.FeedThreshold); err != nil {
		return nil, err
	}
	if len(env.Payload) > 0 {
		return env.Payload, nil
	}
	// Strip only top-level `signatures` key for flat signed advisory JSON.
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, err
	}
	delete(obj, "signatures")
	delete(obj, "expires_at")
	return json.Marshal(obj)
}

func atomicWriteFile(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".nlkfw-adv-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// ParseOSVResponse converts an OSV.dev (`api.osv.dev/v1/query`) JSON response into
// validated TrustWall VulnerabilityRules for component.
func ParseOSVResponse(raw []byte, component string) ([]VulnerabilityRule, error) {
	var resp struct {
		Vulns []struct {
			ID       string `json:"id"`
			Summary  string `json:"summary"`
			Aliases  []string `json:"aliases"`
			Affected []struct {
				Ranges []struct {
					Type   string `json:"type"`
					Events []struct {
						Introduced string `json:"introduced"`
						Fixed      string `json:"fixed"`
					} `json:"events"`
				} `json:"ranges"`
			} `json:"affected"`
			References []struct {
				URL string `json:"url"`
			} `json:"references"`
		} `json:"vulns"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, fmt.Errorf("parse OSV response: %w", err)
	}
	comp := strings.ToLower(strings.TrimSpace(component))
	var out []VulnerabilityRule
	for _, v := range resp.Vulns {
		id := v.ID
		for _, al := range v.Aliases {
			if strings.HasPrefix(strings.ToUpper(al), "CVE-") {
				id = al
				break
			}
		}
		var refs []string
		for _, r := range v.References {
			if strings.HasPrefix(r.URL, "https://") {
				refs = append(refs, r.URL)
				if len(refs) >= 3 {
					break
				}
			}
		}
		for _, aff := range v.Affected {
			for _, rng := range aff.Ranges {
				var intro, fixed string
				for _, ev := range rng.Events {
					if ev.Introduced != "" && ev.Introduced != "0" {
						intro = ev.Introduced
					}
					if ev.Fixed != "" {
						fixed = ev.Fixed
					}
				}
				if fixed == "" {
					continue
				}
				cand := VulnerabilityRule{
					ID:         id,
					Component:  comp,
					Severity:   "high",
					Introduced: intro,
					Fixed:      fixed,
					Summary:    v.Summary,
					References: refs,
					Source:     "osv",
					Backport:   true,
				}
				if _, err := validateVulnerabilityRule(cand); err == nil {
					out = append(out, cand)
				}
			}
		}
	}
	return out, nil
}
