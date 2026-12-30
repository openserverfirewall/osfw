# Migrating from CSF to nlkfw

`nlkfw` provides a zero-downtime migration path from ConfigServer Security & Firewall (`Aetherinox/csf-firewall` or legacy CSF v14/v15).

## 1. Discover the Host
```bash
nlkfw discover
```
Checks OS family (AlmaLinux, Rocky, CentOS, Ubuntu, Debian, Alpine, Windows Server), kernel version, active firewalls (`ufw`, `firewalld`, `csf`), Docker/Kubernetes, and service log paths.

## 2. Import Legacy CSF Config
```bash
nlkfw import csf --dir /etc/csf --out /etc/nlkfw/nlkfw.yaml --json > migration-report.json
```
- Maps `TCP_IN/OUT`, `UDP_IN/OUT`, `TCP6_IN/OUT`, `UDP6_IN/OUT`, `PORTFLOOD`, `CONNLIMIT`, `SYNFLOOD`, `CC_DENY`/`CC_ALLOW`, `csf.allow`, and `csf.ignore` (including `tcp|in|d=22|s=...` pipe syntax).
- Always forces **`dry_run: true`** after import so you can verify safely before enforcing.
- Lists directives needing manual review (`csf.redirect`, `csf.pignore`, `csfpre.sh`, `csfpost.sh`, `LF_*`) in `manual_review`.

## 3. Check CSF's `csget` Auto-Updater
```bash
nlkfw csf check-csget --dir /etc/csf
```
Reports whether CSF's unauthenticated `csget` updater is present without modifying CSF files.

## 4. Validate & Preview Rules
```bash
nlkfw config validate --config /etc/nlkfw/nlkfw.yaml
nlkfw config explain --config /etc/nlkfw/nlkfw.yaml
```

## 5. Cut Over Safely
1. Start in `mode: csf_coexist` or `dry_run: true` and review `audit.jsonl` (`nlkfw audit verify --file /var/log/nlkfw/audit.jsonl`).
2. When ready on Linux kernel `>= 5.4`, disable CSF (`csf -x`), switch `mode: native`, set `dry_run: false`, and send `SIGHUP` (or restart `nlkfw`).
3. Emergency scoped cleanup (never touches Docker/K8s/OS rules):
   ```bash
   nlkfw recover --flush-own
   ```
