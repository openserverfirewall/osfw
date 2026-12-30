package jails

import (
	"net/netip"
	"testing"
	"time"
)

func TestJailProgressiveBackoff(t *testing.T) {
	eng, err := NewEngine([]Jail{{
		Name: "sshd", Enabled: true,
		FilterRegex:      `from\s+([0-9.]+)\s+port`,
		MaxRetry:         2,
		FindTime:         "5m",
		BanTime:          "1h",
		BanTimeIncrement: true,
		BanTimeFactor:    2.0,
		MaxBanTime:       "3h",
	}})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	ln := "Failed password from 203.0.113.5 port 22"

	if _, hit := eng.ProcessLine("sshd", ln, now); hit {
		t.Fatalf("first hit must not ban")
	}
	d1, hit := eng.ProcessLine("sshd", ln, now.Add(10*time.Second))
	if !hit || d1.Duration != time.Hour || d1.BanCount != 1 || d1.IP != netip.MustParseAddr("203.0.113.5") {
		t.Fatalf("expected 1h first ban, got (%+v, %v)", d1, hit)
	}
	_, _ = eng.ProcessLine("sshd", ln, now.Add(20*time.Second))
	d2, hit := eng.ProcessLine("sshd", ln, now.Add(30*time.Second))
	if !hit || d2.Duration != 2*time.Hour || d2.BanCount != 2 {
		t.Fatalf("expected 2h second progressive ban, got (%+v, %v)", d2, hit)
	}
	_, _ = eng.ProcessLine("sshd", ln, now.Add(40*time.Second))
	d3, hit := eng.ProcessLine("sshd", ln, now.Add(50*time.Second))
	if !hit || d3.Duration != 3*time.Hour {
		t.Fatalf("expected 3h capped ban, got (%+v, %v)", d3, hit)
	}
}

func TestParseFail2BanINI(t *testing.T) {
	ini := `
[DEFAULT]
bantime = 3600
findtime = 600
maxretry = 4
bantime.increment = true
bantime.maxtime = 7d
ignoreip = 127.0.0.1 198.51.100.0/24

[sshd]
enabled = true
maxretry = 3
action = iptables-multiport[name=SSH]

[custom-app]
enabled = true
logpath = /var/log/custom.log
`
	rep := ParseFail2BanINI(ini)
	if len(rep.Jails) != 2 {
		t.Fatalf("expected 2 jails, got %+v", rep.Jails)
	}
	if rep.Jails[0].Name != "sshd" || !rep.Jails[0].Enabled || rep.Jails[0].MaxRetry != 3 || !rep.Jails[0].BanTimeIncrement {
		t.Fatalf("unexpected sshd jail: %+v", rep.Jails[0])
	}
	if len(rep.ManualReview) < 3 {
		t.Fatalf("expected manual review notes for ignoreip, action, and custom-app filter, got %+v", rep.ManualReview)
	}
}
