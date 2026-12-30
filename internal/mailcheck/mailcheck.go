package mailcheck

import (
	"context"
	"fmt"
	"net"
	"os"
	"strings"
	"time"
)

// Check represents one mail/DNS security finding.
type Check struct {
	ID       string `json:"id"`
	Status   string `json:"status"` // ok | warn | fail
	Severity string `json:"severity"`
	Detail   string `json:"detail"`
	Fix      string `json:"fix,omitempty"`
}

// Report summarizes domain mail security posture (MX, SPF, DMARC, optional DKIM).
type Report struct {
	Domain    string  `json:"domain"`
	CheckedAt string  `json:"checked_at"`
	OK        bool    `json:"ok"`
	Checks    []Check `json:"checks"`
}

// EvaluateRecords validates already-fetched MX, apex TXT, DMARC TXT, and optional DKIM TXT records.
func EvaluateRecords(domain string, mx []string, apexTXT []string, dmarcTXT []string, dkimSelector string, dkimTXT []string) Report {
	rep := Report{
		Domain:    strings.TrimSpace(strings.ToLower(domain)),
		CheckedAt: time.Now().UTC().Format(time.RFC3339),
		OK:        true,
		Checks:    []Check{},
	}

	if len(mx) == 0 {
		rep.Checks = append(rep.Checks, Check{
			ID: "mx", Status: "warn", Severity: "medium",
			Detail: "no MX records found",
			Fix:    "Add MX record if this domain receives email (or publish Null MX '0 .')",
		})
	} else {
		rep.Checks = append(rep.Checks, Check{
			ID: "mx", Status: "ok", Severity: "info",
			Detail: fmt.Sprintf("%d MX record(s): %s", len(mx), strings.Join(mx, ", ")),
		})
	}

	var spf []string
	for _, t := range apexTXT {
		lt := strings.ToLower(strings.TrimSpace(t))
		if strings.HasPrefix(lt, "v=spf1") {
			spf = append(spf, strings.TrimSpace(t))
		}
	}
	switch {
	case len(spf) == 0:
		rep.OK = false
		rep.Checks = append(rep.Checks, Check{
			ID: "spf", Status: "fail", Severity: "high",
			Detail: "missing SPF TXT record",
			Fix:    "Publish 'v=spf1 mx ~all' (or authorized IPs ending in -all/~all)",
		})
	case len(spf) > 1:
		rep.OK = false
		rep.Checks = append(rep.Checks, Check{
			ID: "spf", Status: "fail", Severity: "high",
			Detail: fmt.Sprintf("multiple SPF records (%d) violate RFC 7208", len(spf)),
			Fix:    "Merge all SPF records into a single v=spf1 TXT record",
		})
	default:
		low := strings.ToLower(spf[0])
		if strings.Contains(low, "+all") || (strings.Contains(low, " all") && !strings.Contains(low, "-all") && !strings.Contains(low, "~all") && !strings.Contains(low, "?all")) {
			rep.OK = false
			rep.Checks = append(rep.Checks, Check{
				ID: "spf", Status: "fail", Severity: "critical",
				Detail: "overly permissive SPF (+all allows any sender)",
				Fix:    "Change +all to ~all or -all",
			})
		} else {
			rep.Checks = append(rep.Checks, Check{
				ID: "spf", Status: "ok", Severity: "info",
				Detail: spf[0],
			})
		}
	}

	var dmarc []string
	for _, t := range dmarcTXT {
		lt := strings.ToLower(strings.TrimSpace(t))
		if strings.HasPrefix(lt, "v=dmarc1") {
			dmarc = append(dmarc, strings.TrimSpace(t))
		}
	}
	if len(dmarc) == 0 {
		rep.OK = false
		rep.Checks = append(rep.Checks, Check{
			ID: "dmarc", Status: "fail", Severity: "high",
			Detail: "missing _dmarc TXT record",
			Fix:    "Publish '_dmarc." + rep.Domain + " TXT \"v=DMARC1; p=quarantine; pct=100\"'",
		})
	} else {
		low := strings.ToLower(dmarc[0])
		if strings.Contains(low, "p=none") {
			rep.Checks = append(rep.Checks, Check{
				ID: "dmarc", Status: "warn", Severity: "medium",
				Detail: "DMARC is in monitor-only mode (p=none)",
				Fix:    "Move policy to p=quarantine or p=reject after verifying legitimate senders",
			})
		} else {
			rep.Checks = append(rep.Checks, Check{
				ID: "dmarc", Status: "ok", Severity: "info",
				Detail: dmarc[0],
			})
		}
	}

	if dkimSelector != "" {
		found := false
		for _, t := range dkimTXT {
			if strings.Contains(strings.ToLower(t), "v=dkim1") {
				found = true
				rep.Checks = append(rep.Checks, Check{
					ID: "dkim:" + dkimSelector, Status: "ok", Severity: "info",
					Detail: "DKIM public key record present",
				})
				break
			}
		}
		if !found {
			rep.Checks = append(rep.Checks, Check{
				ID: "dkim:" + dkimSelector, Status: "warn", Severity: "medium",
				Detail: fmt.Sprintf("no v=DKIM1 record found at %s._domainkey.%s", dkimSelector, rep.Domain),
				Fix:    "Verify DKIM selector name or enable DKIM signing on your mail server",
			})
		}
	}

	return rep
}

// InspectDomain performs live DNS lookups (with timeout) for MX, SPF, DMARC, and optional DKIM.
func InspectDomain(ctx context.Context, domain, dkimSelector string, timeout time.Duration) Report {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	r := net.DefaultResolver

	var mx []string
	if mxs, err := r.LookupMX(cctx, domain); err == nil {
		for _, m := range mxs {
			mx = append(mx, strings.TrimSuffix(m.Host, "."))
		}
	}
	apexTXT, _ := r.LookupTXT(cctx, domain)
	dmarcTXT, _ := r.LookupTXT(cctx, "_dmarc."+domain)
	var dkimTXT []string
	if dkimSelector != "" {
		dkimTXT, _ = r.LookupTXT(cctx, dkimSelector+"._domainkey."+domain)
	}
	return EvaluateRecords(domain, mx, apexTXT, dmarcTXT, dkimSelector, dkimTXT)
}

// CheckMailQueue inspects a Postfix/Exim spool directory count for potential spam bursts.
func CheckMailQueue(dir string) Check {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return Check{ID: "mailq:" + dir, Status: "ok", Severity: "info", Detail: "queue directory not present on this host"}
	}
	count := len(entries)
	switch {
	case count >= 500:
		return Check{ID: "mailq:" + dir, Status: "fail", Severity: "critical", Detail: fmt.Sprintf("very large mail queue (%d entries)", count), Fix: "Investigate compromised PHP/SMTP account or open relay immediately"}
	case count >= 100:
		return Check{ID: "mailq:" + dir, Status: "warn", Severity: "high", Detail: fmt.Sprintf("elevated mail queue (%d entries)", count), Fix: "Review outbound mail logs and queue senders"}
	default:
		return Check{ID: "mailq:" + dir, Status: "ok", Severity: "info", Detail: fmt.Sprintf("mail queue count=%d", count)}
	}
}
