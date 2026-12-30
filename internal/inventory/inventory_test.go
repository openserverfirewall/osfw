package inventory

import "testing"

func TestParseVersionStringsMessyBanners(t *testing.T) {
	cases := []struct {
		raw  string
		want string
	}{
		{"PHP 7.4.33 (cli) (built: Nov 2 2022)", "7.4.33"},
		{"PHP 8.3.14-1.el9 (fpm-fcgi)", "8.3.14"},
		{"nginx version: nginx/1.24.0 (Ubuntu)", "1.24.0"},
		{"Server version: Apache/2.4.58 (Ubuntu)", "2.4.58"},
		{"OpenSSH_9.6p1 Ubuntu-3ubuntu13.5, OpenSSL 3.0.13", "9.6"},
		{"OpenSSL 3.0.7 1 Nov 2022", "3.0.7"},
		{"mysql  Ver 15.1 Distrib 10.6.16-MariaDB", "10.6.16"},
		{"Redis server v=7.0.15 sha=00000000", "7.0.15"},
		{"no version here at all", ""},
	}
	for _, tc := range cases {
		got := ParseSemver(tc.raw)
		if got.String() != tc.want {
			t.Fatalf("ParseSemver(%q) = %q, want %q", tc.raw, got.String(), tc.want)
		}
	}
}

type fakeInvProbe struct {
	bins    map[string]string // full path or name -> version banner output
	phpBins []string
}

func (f fakeInvProbe) FindPHPBinaries() []string { return f.phpBins }
func (f fakeInvProbe) RunVersion(bin string, _ ...string) (string, bool) {
	v, ok := f.bins[bin]
	return v, ok
}

func TestScanMultiPHPAndServices(t *testing.T) {
	items := Scan(fakeInvProbe{
		phpBins: []string{"/usr/local/php74/bin/php", "/opt/cpanel/ea-php81/root/usr/bin/php", "/usr/bin/php8.3"},
		bins: map[string]string{
			"/usr/local/php74/bin/php":              "PHP 7.4.33 (cli)",
			"/opt/cpanel/ea-php81/root/usr/bin/php": "PHP 8.1.30 (cli)",
			"/usr/bin/php8.3":                       "PHP 8.3.14 (cli)",
			"nginx":                                 "nginx version: nginx/1.24.0",
			"sshd":                                  "OpenSSH_9.6p1",
			"mariadb":                               "mysql  Ver 15.1 Distrib 10.6.16-MariaDB",
			"mysql":                                 "mysql  Ver 15.1 Distrib 10.6.16-MariaDB",
			"exim":                                  "error while loading shared libraries: libfoo.so.1.2",
		},
	})
	if len(items) != 6 {
		t.Fatalf("expected exactly 6 items (3 PHPs + nginx + sshd + deduplicated mariadb, ignoring bogus exim error), got %+v", items)
	}
	for _, it := range items {
		if it.Name == "exim" {
			t.Fatalf("shared library error must not be parsed as exim version: %+v", it)
		}
	}
}

func TestResolveSystemBinaryRejectsPathHijack(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("PATH", tmp)
	// Even if a writable directory is first in PATH, Unix system binary resolution must ignore it.
	if p := resolveUnixSystemBin("nginx", []string{"/nonexistent-nlkfw-dir"}); p != "" {
		t.Fatalf("expected empty path when binary missing from fixed system dirs, got %q", p)
	}
}
