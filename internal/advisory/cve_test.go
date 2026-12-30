package advisory

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/openserverfirewall/osfw/internal/inventory"
	"github.com/openserverfirewall/osfw/internal/updater"
)

func TestCVEVersionRangeMatchingAndBackportHints(t *testing.T) {
	eng := NewEngine()
	inv := []inventory.Component{
		{Name: "php", Version: inventory.ParseSemver("8.2.15"), Binary: "/usr/bin/php8.2"},
		{Name: "php", Version: inventory.ParseSemver("8.3.14"), Binary: "/usr/bin/php8.3"},
		{Name: "openssh", Version: inventory.ParseSemver("8.7p1"), Binary: "sshd"},
		{Name: "docker", Version: inventory.ParseSemver("26.1.0"), Binary: "docker"},
		{Name: "docker", Version: inventory.ParseSemver("29.10.2"), Binary: "docker"},
		{Name: "exim", Version: inventory.ParseSemver("4.97.0"), Binary: "exim"},
	}

	findings := eng.EvaluateInventoryForOS(inv, "rhel")
	ids := make([]string, 0, len(findings))
	for _, f := range findings {
		ids = append(ids, f.Component+":"+f.ID)
	}
	// PHP 8.2.15 must match CVE-2024-4577 (< 8.2.20), PHP 8.3.14 must NOT (>= 8.3.8).
	if !slices.Contains(ids, "php:CVE-2024-4577") {
		t.Fatalf("expected PHP 8.2.15 flagged for CVE-2024-4577, got %+v", findings)
	}
	for _, f := range findings {
		if f.Component == "php" && f.Version == "8.3.14" && f.ID == "CVE-2024-4577" {
			t.Fatalf("patched PHP 8.3.14 must NOT be flagged for CVE-2024-4577")
		}
		if f.Component == "docker" && f.Version == "29.10.2" {
			t.Fatalf("patched Docker 29.10.2 must NOT be flagged: %+v", f)
		}
		if f.Component == "openssh" && f.ID == "CVE-2024-6387" {
			if f.Confidence != "verify_backport" || !strings.Contains(f.UpgradeHint, "dnf upgrade") {
				t.Fatalf("expected RHEL backport awareness & dnf upgrade hint, got %+v", f)
			}
		}
		if f.Component == "docker" && f.ID == "CVE-2024-41110" && f.FixedVersion != "27.1.1" {
			t.Fatalf("expected fixed_version 27.1.1 for Docker CVE-2024-41110, got %+v", f)
		}
	}
	if !slices.Contains(ids, "exim:CVE-2024-39929") {
		t.Fatalf("expected Exim 4.97.0 flagged for CVE-2024-39929, got %+v", findings)
	}
}

func TestLoadAdvisoryFeedVulnerabilityValidation(t *testing.T) {
	// Invalid fixed <= introduced rejected.
	badRange := `{"schema":"trustwall.advisory.v1","version":1,"vulnerabilities":[{"id":"CVE-2026-1","component":"nginx","severity":"high","introduced":"1.26.0","fixed":"1.25.0","summary":"bad"}]}`
	if _, err := LoadAdvisoryFeedJSON([]byte(badRange)); err == nil {
		t.Fatalf("expected fixed <= introduced rejected")
	}
	// HTTP (non-HTTPS) reference rejected.
	badRef := `{"schema":"trustwall.advisory.v1","version":1,"vulnerabilities":[{"id":"CVE-2026-2","component":"nginx","severity":"high","fixed":"1.27.0","summary":"bad","references":["http://evil.example/x"]}]}`
	if _, err := LoadAdvisoryFeedJSON([]byte(badRef)); err == nil {
		t.Fatalf("expected non-https reference rejected")
	}
	// Valid custom CVE rule loads and matches host inventory.
	good := `{"schema":"trustwall.advisory.v1","version":2,"vulnerabilities":[{"id":"CVE-2026-9999","component":"caddy","severity":"critical","introduced":"2.7.0","fixed":"2.8.5","cvss":9.1,"summary":"Caddy test CVE","references":["https://nvd.nist.gov/vuln/detail/CVE-2026-9999"]}]}`
	feed, err := LoadAdvisoryFeedJSON([]byte(good))
	if err != nil || len(feed.Vulnerabilities) != 1 {
		t.Fatalf("expected valid CVE feed, got (%+v, %v)", feed, err)
	}
	eng := NewEngine()
	eng.AddFeed(feed)
	found := eng.EvaluateInventoryForOS([]inventory.Component{{Name: "caddy", Version: inventory.ParseSemver("2.8.1"), Binary: "caddy"}}, "debian")
	if len(found) != 1 || found[0].ID != "CVE-2026-9999" || !strings.Contains(found[0].UpgradeHint, "apt install --only-upgrade") {
		t.Fatalf("expected custom CVE finding with debian upgrade hint, got %+v", found)
	}
}

func TestParseOSVResponseAndSignedFetch(t *testing.T) {
	osvJSON := `{
		"vulns": [{
			"id": "GHSA-xxxx-yyyy",
			"aliases": ["CVE-2025-1234"],
			"summary": "Sample OSV vulnerability",
			"affected": [{
				"ranges": [{"type":"SEMVER","events":[{"introduced":"1.20.0"},{"fixed":"1.24.2"}]}]
			}],
			"references": [{"url":"https://osv.dev/vulnerability/GHSA-xxxx-yyyy"}]
		}]
	}`
	rules, err := ParseOSVResponse([]byte(osvJSON), "nginx")
	if err != nil || len(rules) != 1 || rules[0].ID != "CVE-2025-1234" || rules[0].Fixed != "1.24.2" {
		t.Fatalf("unexpected OSV conversion: (%+v, %v)", rules, err)
	}

	// Refuse plain http:// feed URL.
	if _, err := FetchSignedAdvisoryFeed(context.Background(), "http://example.com/feed.json", "", nil, nil); err == nil {
		t.Fatalf("expected non-https URL rejected")
	}

	// Verify Ed25519 signed HTTPS advisory feed fetch + atomic cache write.
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	root := &updater.TrustRoot{
		Schema:        updater.RootSchema,
		Version:       1,
		Threshold:     1,
		FeedThreshold: 1,
		FeedKeys:      []updater.KeyEntry{{KeyID: "feed-1", PublicKey: base64.StdEncoding.EncodeToString(pub)}},
	}
	payload := map[string]any{
		"schema":  AdvisoryFeedSchema,
		"version": 5,
		"vulnerabilities": []map[string]any{{
			"id":        "CVE-2026-5555",
			"component": "redis",
			"severity":  "high",
			"fixed":     "7.4.2",
			"summary":   "Signed feed test",
		}},
		"expires_at": time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339),
	}
	rawUnsigned, _ := json.Marshal(payload)
	canon, _ := updater.CanonicalJSONBytesWithoutSignatures(rawUnsigned)
	sig, _ := updater.SignPayload(canon, "feed-1", priv)
	payload["signatures"] = []updater.Signature{sig}
	signedBytes, _ := json.Marshal(payload)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(signedBytes)
	}))
	defer srv.Close()

	cache := filepath.Join(t.TempDir(), "advisory-cache.json")
	feed, err := FetchSignedAdvisoryFeed(context.Background(), srv.URL+"/advisory.json", cache, root, srv.Client())
	if err != nil || len(feed.Vulnerabilities) != 1 || feed.Version != 5 {
		t.Fatalf("expected signed HTTPS advisory fetch to succeed, got (%+v, %v)", feed, err)
	}
	// Cached file must load cleanly offline via LoadAdvisoryFeedFile.
	cachedFeed, err := LoadAdvisoryFeedFile(cache)
	if err != nil || cachedFeed.Version != 5 {
		t.Fatalf("expected cached advisory feed readable offline, got (%+v, %v)", cachedFeed, err)
	}
}
