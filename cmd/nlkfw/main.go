package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/openserverfirewall/osfw/internal/advisory"
	"github.com/openserverfirewall/osfw/internal/audit"
	"github.com/openserverfirewall/osfw/internal/auditcheck"
	"github.com/openserverfirewall/osfw/internal/containercheck"
	"github.com/openserverfirewall/osfw/internal/core"
	"github.com/openserverfirewall/osfw/internal/correlate"
	"github.com/openserverfirewall/osfw/internal/docker"
	"github.com/openserverfirewall/osfw/internal/fim"
	"github.com/openserverfirewall/osfw/internal/firewall"
	linuxfw "github.com/openserverfirewall/osfw/internal/firewall/linux"
	winfw "github.com/openserverfirewall/osfw/internal/firewall/windows"
	"github.com/openserverfirewall/osfw/internal/hardening"
	"github.com/openserverfirewall/osfw/internal/hub"
	"github.com/openserverfirewall/osfw/internal/incident"
	"github.com/openserverfirewall/osfw/internal/inventory"
	"github.com/openserverfirewall/osfw/internal/ipc"
	"github.com/openserverfirewall/osfw/internal/jails"
	"github.com/openserverfirewall/osfw/internal/mailcheck"
	"github.com/openserverfirewall/osfw/internal/malware"
	"github.com/openserverfirewall/osfw/internal/modsec"
	"github.com/openserverfirewall/osfw/internal/osdetect"
	"github.com/openserverfirewall/osfw/internal/outbound"
	"github.com/openserverfirewall/osfw/internal/persist"
	"github.com/openserverfirewall/osfw/internal/policy"
	"github.com/openserverfirewall/osfw/internal/reputation"
	"github.com/openserverfirewall/osfw/internal/selfcheck"
	"github.com/openserverfirewall/osfw/internal/store"
	"github.com/openserverfirewall/osfw/internal/tlscheck"
	"github.com/openserverfirewall/osfw/internal/tui"
	"github.com/openserverfirewall/osfw/internal/ui"
	"github.com/openserverfirewall/osfw/internal/updater"
	"github.com/openserverfirewall/osfw/internal/waap"
	"github.com/openserverfirewall/osfw/internal/whitelist"
	"github.com/openserverfirewall/osfw/pkg/protocol"
)

const Version = "1.2.6"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	var err error
	switch os.Args[1] {
	case "version":
		fmt.Printf("osfw (Open Server Firewall) %s\n", Version)
	case "config":
		err = cmdConfig(os.Args[2:])
	case "import":
		err = cmdImport(os.Args[2:])
	case "audit":
		err = cmdAudit(os.Args[2:])
	case "update":
		err = cmdUpdate(os.Args[2:])
	case "daemon":
		err = cmdDaemon(os.Args[2:])
	case "confirm":
		err = cmdConfirm(os.Args[2:])
	case "csf":
		err = cmdCSF(os.Args[2:])
	case "discover":
		err = cmdDiscover(os.Args[2:])
	case "recover":
		err = cmdRecover(os.Args[2:])
	case "inventory":
		err = cmdInventory(os.Args[2:])
	case "advisory":
		err = cmdAdvisory(os.Args[2:])
	case "waap":
		err = cmdWAAP(os.Args[2:])
	case "malware":
		err = cmdMalware(os.Args[2:])
	case "rbl":
		err = cmdRBL(os.Args[2:])
	case "jails":
		err = cmdJails(os.Args[2:])
	case "modsec":
		err = cmdModSec(os.Args[2:])
	case "sysctl":
		err = cmdSysctl(os.Args[2:])
	case "outbound":
		err = cmdOutbound(os.Args[2:])
	case "self-check":
		err = cmdSelfCheck(os.Args[2:])
	case "fim":
		err = cmdFIM(os.Args[2:])
	case "persist":
		err = cmdPersist(os.Args[2:])
	case "tls":
		err = cmdTLS(os.Args[2:])
	case "mail":
		err = cmdMail(os.Args[2:])
	case "container":
		err = cmdContainer(os.Args[2:])
	case "incident":
		err = cmdIncident(os.Args[2:])
	case "hub":
		err = cmdHub(os.Args[2:])
	case "status":
		err = cmdStatus(os.Args[2:])
	case "top":
		err = cmdTop(os.Args[2:])
	case "ui":
		err = cmdUI(os.Args[2:])
	case "ban":
		err = cmdBan(os.Args[2:])
	case "unban":
		err = cmdUnban(os.Args[2:])
	case "explain-ip":
		err = cmdExplainIP(os.Args[2:])
	case "replay":
		err = cmdReplay(os.Args[2:])
	case "render-nft":
		err = cmdRenderNft(os.Args[2:])
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: osfw <version|discover|inventory|advisory|waap|malware|rbl|jails|modsec|sysctl|outbound|fim|persist|tls|mail|container|incident|hub|self-check|audit|top|ui|status|ban|unban|explain-ip|replay|render-nft|config|import|update|daemon|confirm|recover|csf> [args]")
}

func printOut(v any, asJSON bool) error {
	if asJSON {
		raw, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(raw))
		return nil
	}
	fmt.Printf("%v\n", v)
	return nil
}

func cmdConfig(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: nlkfw config <validate|explain|diff>")
	}
	sub := args[0]
	fs := flag.NewFlagSet("config "+sub, flag.ContinueOnError)
	cfgPath := fs.String("config", "nlkfw.yaml", "path to YAML policy file")
	otherPath := fs.String("other", "", "path to second YAML policy file (for diff)")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}

	switch sub {
	case "validate":
		eff, err := policy.Load(*cfgPath)
		if err != nil {
			return err
		}
		return printOut(map[string]any{"valid": true, "mode": eff.Policy.Mode, "dry_run": eff.Policy.DryRun}, *asJSON)
	case "explain":
		eff, err := policy.Load(*cfgPath)
		if err != nil {
			return err
		}
		items := eff.Explain()
		if *asJSON {
			return printOut(items, true)
		}
		for _, it := range items {
			fmt.Printf("%-38s = %-20s (%s)\n", it.Path, it.Value, it.Origin)
		}
		return nil
	case "diff":
		prev, err := policy.Load(*cfgPath)
		if err != nil {
			return err
		}
		next, err := policy.Load(*otherPath)
		if err != nil {
			return err
		}
		lines := policy.Diff(&prev.Policy, &next.Policy)
		if *asJSON {
			return printOut(lines, true)
		}
		for _, l := range lines {
			fmt.Println(l)
		}
		return nil
	default:
		return fmt.Errorf("unknown config subcommand %q", sub)
	}
}

func cmdImport(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: nlkfw import <csf|fail2ban> --dir <path> [--out file.yaml] [--json]")
	}
	if args[0] == "fail2ban" {
		fs := flag.NewFlagSet("import fail2ban", flag.ContinueOnError)
		dir := fs.String("dir", "/etc/fail2ban", "Fail2Ban configuration directory")
		out := fs.String("out", "", "optional output YAML path")
		asJSON := fs.Bool("json", false, "output JSON report")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		rep, err := jails.ImportFail2BanDir(*dir)
		if err != nil {
			return err
		}
		if *out != "" {
			raw, err := yaml.Marshal(rep.Jails)
			if err != nil {
				return err
			}
			if err := os.WriteFile(*out, raw, 0o600); err != nil {
				return err
			}
		}
		if *asJSON {
			return printOut(rep, true)
		}
		fmt.Printf("Imported Fail2Ban from %s (jails=%d, manual_review=%d)\n", *dir, len(rep.Jails), len(rep.ManualReview))
		for _, m := range rep.ManualReview {
			fmt.Printf("  [review] %s\n", m)
		}
		return nil
	}
	if args[0] != "csf" {
		return fmt.Errorf("usage: nlkfw import <csf|fail2ban> --dir <path> [--out file.yaml] [--json]")
	}
	fs := flag.NewFlagSet("import csf", flag.ContinueOnError)
	dir := fs.String("dir", "/etc/csf", "CSF configuration directory")
	out := fs.String("out", "", "optional output YAML path")
	asJSON := fs.Bool("json", false, "output JSON report")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	rep, err := policy.ImportCSF(*dir)
	if err != nil {
		return err
	}
	if *out != "" {
		raw, err := yaml.Marshal(rep.Policy)
		if err != nil {
			return err
		}
		if err := os.WriteFile(*out, raw, 0o600); err != nil {
			return err
		}
	}
	if *asJSON {
		return printOut(rep, true)
	}
	fmt.Printf("Imported CSF from %s (dry_run=%v, mapped=%d, manual_review=%d)\n", *dir, rep.Policy.DryRun, len(rep.Mapped), len(rep.ManualReview))
	for _, m := range rep.ManualReview {
		fmt.Printf("  [review] %s\n", m)
	}
	return nil
}

func cmdAudit(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: nlkfw audit <verify|check> [args]")
	}
	if args[0] == "check" {
		return cmdAuditCheck(args[1:])
	}
	if args[0] != "verify" {
		return fmt.Errorf("usage: nlkfw audit <verify|check> [args]")
	}
	fs := flag.NewFlagSet("audit verify", flag.ContinueOnError)
	file := fs.String("file", "", "audit JSONL file path")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	n, err := audit.Verify(*file)
	if err != nil {
		return err
	}
	fmt.Printf("audit log OK: %d verified entries\n", n)
	return nil
}

func cmdAuditCheck(args []string) error {
	fs := flag.NewFlagSet("audit check", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "optional YAML policy file")
	csfDir := fs.String("csf-dir", "/etc/csf", "CSF directory to check csget auto-updater")
	asJSON := fs.Bool("json", false, "output JSON report")
	if err := fs.Parse(args); err != nil {
		return err
	}
	pol := policy.DefaultPolicy()
	if *cfgPath != "" {
		eff, err := policy.Load(*cfgPath)
		if err != nil {
			return err
		}
		pol = eff.Policy
	}
	host := osdetect.DetectHost(nil)
	dInfo := docker.Detect(nil)
	items := inventory.Scan(nil)
	adv := advisory.NewEngine()
	findings := adv.EvaluateInventoryForOS(items, host.OS.Family)
	csgetActive, _ := linuxfw.CheckCsgetStatus(*csfDir)
	rep := auditcheck.Evaluate(auditcheck.Input{
		Policy:      pol,
		Docker:      dInfo,
		Findings:    findings,
		CsgetActive: csgetActive,
		OSFamily:    host.OS.Family,
	})
	if *asJSON {
		return printOut(rep, true)
	}
	fmt.Printf("Security Posture Score: %s (%d/100)  [pass=%d warn=%d fail=%d]\n",
		rep.Grade, rep.Percent, rep.Passed, rep.Warnings, rep.Failed)
	for _, c := range rep.Checks {
		fmt.Printf("  [%-4s] %2d/%-2d  %s\n", c.Status, c.Points, c.MaxPoints, c.Title)
		if c.Recommendation != "" {
			fmt.Printf("         -> %s\n", c.Recommendation)
		}
	}
	return nil
}

func cmdUpdate(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: nlkfw update <status|verify>")
	}
	sub := args[0]
	fs := flag.NewFlagSet("update "+sub, flag.ContinueOnError)
	cfgPath := fs.String("config", "", "policy YAML file path (required for verify to load whitelist & update policy)")
	statePath := fs.String("state", "state.json", "state file path")
	rootPath := fs.String("root", "", "trust_roots.json path")
	manifestPath := fs.String("manifest", "", "manifest or feed JSON path")
	channel := fs.String("channel", "binary", "binary | feed")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	switch sub {
	case "status":
		st, err := store.Open(*statePath)
		if err != nil {
			return err
		}
		return printOut(st.Get().Updater, *asJSON)
	case "verify":
		if *rootPath == "" || *manifestPath == "" {
			return fmt.Errorf("--root and --manifest are required")
		}
		now := time.Now().UTC()
		rootRaw, err := os.ReadFile(*rootPath)
		if err != nil {
			return err
		}
		root, err := updater.VerifyTrustRootBytes(rootRaw, now)
		if err != nil {
			return fmt.Errorf("invalid trust root: %w", err)
		}
		raw, err := os.ReadFile(*manifestPath)
		if err != nil {
			return err
		}
		pol := policy.DefaultPolicy()
		if *cfgPath != "" {
			eff, err := policy.Load(*cfgPath)
			if err != nil {
				return err
			}
			pol = eff.Policy
		}
		st, err := store.Open(*statePath)
		if err != nil {
			return err
		}
		snap := st.Get()

		if *channel == "feed" {
			g, err := whitelist.New(whitelist.Config{
				StaticIPs:         pol.Whitelist.StaticIPs,
				StaticCIDRs:       pol.Whitelist.StaticCIDRs,
				IncludeLoopback:   pol.Whitelist.IncludeLoopback,
				IncludePrivate:    pol.Whitelist.IncludePrivate,
				K8sProtectedCIDRs: pol.Whitelist.K8sProtectedCIDRs,
			})
			if err != nil {
				return err
			}
			// Peek feed_name to load persisted prevVersion for rollback protection.
			var namePeek struct {
				FeedName string `json:"feed_name"`
			}
			_ = json.Unmarshal(raw, &namePeek)
			prevVer := snap.Updater.FeedVersions[namePeek.FeedName]
			vf, err := updater.VerifyFeedBundle(raw, root, g, updater.FeedPolicy{
				MaxEntries:    pol.Updates.Feeds.MaxEntries,
				MaxDeltaRatio: pol.Updates.Feeds.MaxDeltaRatio,
				MaxRegexLen:   pol.Updates.Feeds.MaxRegexLen,
				MaxSignatures: pol.Updates.Feeds.MaxSignatures,
			}, prevVer, 0, now)
			if err != nil {
				return err
			}
			return printOut(map[string]any{"valid": true, "feed": vf.FeedName, "version": vf.Version, "cidrs": len(vf.DenyCIDRs)}, *asJSON)
		}

		soak := 72 * time.Hour
		if pol.Updates.Binary.SoakPeriod != "" {
			if d, err := time.ParseDuration(pol.Updates.Binary.SoakPeriod); err == nil {
				soak = d
			}
		}
		payload, err := updater.CanonicalJSONBytesWithoutSignatures(raw)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(payload)
		var seqPeek struct {
			Seq uint64 `json:"seq"`
		}
		_ = json.Unmarshal(raw, &seqPeek)
		firstSeenKey := fmt.Sprintf("seq:%d:%s", seqPeek.Seq, hex.EncodeToString(sum[:]))

		m, ready, err := updater.VerifyBinaryManifestBytes(raw, root, updater.BinaryPolicy{
			SoakPeriod:           soak,
			AllowEmergencyBypass: pol.Updates.Binary.AllowEmergencyBypass,
			Track:                pol.Updates.Binary.Track,
		}, snap.Updater.CurrentBinarySeq, snap.Updater.FirstSeen[firstSeenKey], now)
		if err != nil {
			return err
		}
		return printOut(map[string]any{"valid": true, "version": m.Version, "seq": m.Seq, "ready_to_apply": ready}, *asJSON)
	default:
		return fmt.Errorf("unknown update subcommand %q", sub)
	}
}

func cmdDaemon(args []string) error {
	fs := flag.NewFlagSet("daemon", flag.ContinueOnError)
	cfgPath := fs.String("config", "/etc/nlkfw/nlkfw.yaml", "policy YAML path")
	statePath := fs.String("state", "/var/lib/nlkfw/state.json", "state file path")
	auditPath := fs.String("audit", "/var/log/nlkfw/audit.jsonl", "audit JSONL path")
	sockPath := fs.String("socket", "/var/run/nlkfw/admin.sock", "Unix IPC socket path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	eff, err := policy.Load(*cfgPath)
	if err != nil {
		return err
	}
	st, err := store.Open(*statePath)
	if err != nil {
		return err
	}
	al, err := audit.Open(*auditPath)
	if err != nil {
		return err
	}
	defer al.Close()

	host := osdetect.DetectHost(nil)
	var drv firewall.Driver
	useNftRenderer := false
	switch {
	case runtime.GOOS == "windows":
		drv = winfw.NewWindowsDriver(nil)
	case eff.Policy.Mode == "csf_coexist":
		drv = linuxfw.NewCsfDriver("/usr/sbin/csf", "/var/lib/csf/lock", nil)
	case host.RecommendedMode == "iptables_legacy":
		drv = linuxfw.NewIptablesDriver("iptables", "ip6tables", "ipset", nil)
	default:
		drv = linuxfw.NewNftDriver("nft", eff.Policy.Mode, eff.Policy.Mode == "k8s_safe")
		useNftRenderer = true
	}
	d, err := core.NewDaemon(eff, drv, st, al)
	if err != nil {
		return err
	}
	d.SetOSFamily(host.OS.Family)
	dInfo := docker.Detect(nil)
	if dInfo.Detected && (len(dInfo.Bridges) > 0 || len(dInfo.Subnets) > 0) {
		d.ProtectDocker(dInfo)
		fmt.Fprintf(os.Stderr, "[info] Docker detected; preserving bridges=%v subnets=%v\n", dInfo.Bridges, dInfo.Subnets)
	}
	d.SetDockerDetector(func() docker.Info { return docker.Detect(nil) })
	if useNftRenderer {
		d.SetPolicyRenderer(func(p policy.Policy, wl []netip.Prefix, activeBans []protocol.BanRequest, di docker.Info) ([]byte, error) {
			script, rerr := linuxfw.RenderNftRulesetWithDocker(p, wl, activeBans, nil, p.Mode == "k8s_safe", di)
			if rerr != nil {
				return nil, rerr
			}
			return []byte(script), nil
		})
	}
	for _, w := range host.Warnings {
		fmt.Fprintf(os.Stderr, "[warning] %s\n", w)
	}
	if runtime.GOOS != "windows" {
		var specs []core.LogSourceSpec
		for _, src := range host.Sources {
			if src.Format != "k8s_json" {
				specs = append(specs, core.LogSourceSpec{Service: src.Service, Path: src.LogPath})
			}
		}
		trustedProxies, tpErr := eff.Policy.ParsedTrustedProxies()
		if tpErr != nil {
			return tpErr
		}
		d.AttachSourcesAtEnd(specs, trustedProxies)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := d.Start(ctx); err != nil {
		return err
	}
	defer d.Stop()

	// Run runtime/service inventory probe asynchronously so startup never blocks IPC or log tailing.
	go func() {
		d.SetInventory(inventory.Scan(nil))
	}()

	if eff.Policy.IPC.Enabled && runtime.GOOS != "windows" {
		sp := *sockPath
		if sp == "" || (sp == "/var/run/nlkfw/admin.sock" && eff.Policy.IPC.SocketPath != "") {
			sp = eff.Policy.IPC.SocketPath
		}
		if sp != "" {
			srv := ipc.NewServer(sp, d, []uint32{0}, nil)
			go func() {
				if err := srv.ListenAndServeUnix(ctx); err != nil {
					fmt.Fprintf(os.Stderr, "ipc error: %v\n", err)
				}
			}()
		}
	} else if eff.Policy.IPC.Enabled && runtime.GOOS == "windows" {
		pipeName := eff.Policy.IPC.PipePath
		if pipeName == "" {
			pipeName = ipc.AdminPipeName
		}
		srv := ipc.NewServer("", d, nil, nil)
		go func() {
			if err := srv.ListenAndServePipe(ctx, pipeName); err != nil {
				fmt.Fprintf(os.Stderr, "windows pipe ipc error: %v\n", err)
			}
		}()
	}
	watchReloadSignal(func() {
		next, rerr := policy.Load(*cfgPath)
		if rerr != nil {
			fmt.Fprintf(os.Stderr, "SIGHUP reload rejected: %v\n", rerr)
			return
		}
		if rerr := d.Reload(next); rerr != nil {
			fmt.Fprintf(os.Stderr, "SIGHUP reload apply failed: %v\n", rerr)
			return
		}
		fmt.Println("config reloaded via SIGHUP")
	})
	fmt.Printf("nlkfw %s started (mode=%s, dry_run=%v)\n", Version, eff.Policy.Mode, eff.Policy.DryRun)
	<-ctx.Done()
	return nil
}

func cmdConfirm(args []string) error {
	fs := flag.NewFlagSet("confirm", flag.ContinueOnError)
	statePath := fs.String("state", "/var/lib/nlkfw/state.json", "state file path")
	sockPath := fs.String("socket", "/var/run/nlkfw/admin.sock", "Unix IPC socket path")
	id := fs.String("id", "", "optional pending change id")
	if err := fs.Parse(args); err != nil {
		return err
	}
	// Prefer live daemon IPC to avoid split-brain state.json edits.
	if *sockPath != "" {
		if resp, err := sendUnixIPC(*sockPath, ipc.Request{ID: "cli-confirm", Op: "confirm_policy", Target: *id}); err == nil {
			if !resp.OK {
				return fmt.Errorf("daemon rejected confirm: %s", resp.Error)
			}
			fmt.Println("confirmed pending policy via daemon IPC")
			return nil
		}
	}
	st, err := store.Open(*statePath)
	if err != nil {
		return err
	}
	pc := st.Get().PendingConfirm
	if pc == nil {
		fmt.Println("no pending policy confirmation")
		return nil
	}
	if *id != "" && pc.ID != *id {
		return fmt.Errorf("confirm id mismatch: got %q want %q", *id, pc.ID)
	}
	if err := st.Update(func(s *store.State) error {
		if s.PendingConfirm != nil && s.PendingConfirm.ID == pc.ID {
			s.PendingConfirm = nil
		}
		return nil
	}); err != nil {
		return err
	}
	fmt.Printf("confirmed pending policy %s (offline)\n", pc.ID)
	return nil
}

func sendUnixIPC(sockPath string, req ipc.Request) (ipc.Response, error) {
	conn, err := (&net.Dialer{Timeout: 2 * time.Second}).Dial("unix", sockPath)
	if err != nil {
		return ipc.Response{}, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if err := json.NewEncoder(conn).Encode(req); err != nil {
		return ipc.Response{}, err
	}
	var resp ipc.Response
	if err := json.NewDecoder(conn).Decode(&resp); err != nil {
		return ipc.Response{}, err
	}
	return resp, nil
}

func cmdCSF(args []string) error {
	if len(args) < 1 || args[0] != "check-csget" {
		return fmt.Errorf("usage: nlkfw csf check-csget [--dir /etc/csf]")
	}
	fs := flag.NewFlagSet("csf check-csget", flag.ContinueOnError)
	dir := fs.String("dir", "/etc/csf", "CSF configuration directory")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	active, warn := linuxfw.CheckCsgetStatus(*dir)
	return printOut(map[string]any{"csget_active": active, "warning": warn}, *asJSON)
}

func cmdDiscover(args []string) error {
	fs := flag.NewFlagSet("discover", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "output JSON report")
	if err := fs.Parse(args); err != nil {
		return err
	}
	rep := osdetect.DetectHost(nil)
	if *asJSON {
		return printOut(rep, true)
	}
	fmt.Printf("OS: %s (%s, %s, kernel %d.%d, init=%s)\n", rep.OS.PrettyName, rep.OS.Family, rep.OS.Arch, rep.OS.KernelMajor, rep.OS.KernelMinor, rep.OS.InitSystem)
	fmt.Printf("Recommended mode: %s\n", rep.RecommendedMode)
	fmt.Printf("Detected firewalls: %v | docker=%v | k8s=%v\n", rep.DetectedFirewalls, rep.HasDocker, rep.HasK8s)
	if dInfo := docker.Detect(nil); dInfo.Detected {
		fmt.Printf("Docker bridges: %v | preserved subnets: %v\n", dInfo.Bridges, dInfo.Subnets)
	}
	fmt.Printf("Discovered log sources: %d\n", len(rep.Sources))
	for _, s := range rep.Sources {
		fmt.Printf("  - %-14s %-12s %s\n", s.App, s.Service, s.LogPath)
	}
	for _, w := range rep.Warnings {
		fmt.Printf("  [warning] %s\n", w)
	}
	return nil
}

func cmdRecover(args []string) error {
	fs := flag.NewFlagSet("recover", flag.ContinueOnError)
	flushOwn := fs.Bool("flush-own", false, "print exact scoped cleanup command for nlkfw-owned rules only (never flushes OS rules)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !*flushOwn {
		return fmt.Errorf("specify --flush-own to inspect/run scoped recovery")
	}
	if runtime.GOOS == "windows" {
		fmt.Println("Windows recovery: remove rules matching prefix 'nlkfw-block-*' via PowerShell:")
		fmt.Println("  Get-NetFirewallRule -DisplayName 'nlkfw-block-*' | Remove-NetFirewallRule")
		return nil
	}
	fmt.Println("Linux recovery (scoped — never touches DOCKER-USER, K8s CNI, firewalld, or ufw):")
	fmt.Println("  nft delete table inet nlkfw")
	return nil
}

func cmdInventory(args []string) error {
	fs := flag.NewFlagSet("inventory", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "output JSON report")
	if err := fs.Parse(args); err != nil {
		return err
	}
	items := inventory.Scan(nil)
	host := osdetect.DetectHost(nil)
	adv := advisory.NewEngine()
	findings := adv.EvaluateInventoryForOS(items, host.OS.Family)
	if *asJSON {
		return printOut(map[string]any{"os_family": host.OS.Family, "components": items, "findings": findings}, true)
	}
	fmt.Printf("Discovered components: %d | advisories: %d (os=%s)\n", len(items), len(findings), host.OS.Family)
	for _, c := range items {
		fmt.Printf("  - %-12s %-10s %s\n", c.Name, c.Version.String(), c.Binary)
	}
	for _, f := range findings {
		fmt.Printf("  [%s/%s] %s %s (%s): %s\n", f.Severity, f.Confidence, f.Component, f.Version, f.ID, f.Summary)
		if f.UpgradeHint != "" {
			fmt.Printf("      update: %s\n", f.UpgradeHint)
		}
	}
	return nil
}

func cmdAdvisory(args []string) error {
	if len(args) < 1 || args[0] != "check" {
		return fmt.Errorf("usage: nlkfw advisory check [--os-family debian|rhel|windows] [--feed path] [--url https://...] [--root trust_roots.json] [--cache path] [--json]")
	}
	fs := flag.NewFlagSet("advisory check", flag.ContinueOnError)
	osFam := fs.String("os-family", "", "override detected OS family (debian, rhel, windows)")
	feedPath := fs.String("feed", "", "optional local trustwall.advisory.v1 JSON file")
	feedURL := fs.String("url", "", "optional HTTPS advisory feed URL to sync")
	rootPath := fs.String("root", "", "trust_roots.json path (recommended with --url to enforce Ed25519 signature verification)")
	cachePath := fs.String("cache", "", "optional local cache path when syncing --url")
	asJSON := fs.Bool("json", false, "output JSON report")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}

	fam := *osFam
	if fam == "" {
		fam = osdetect.DetectHost(nil).OS.Family
	}
	adv := advisory.NewEngine()
	if *feedPath != "" {
		f, err := advisory.LoadAdvisoryFeedFile(*feedPath)
		if err != nil {
			return err
		}
		adv.AddFeed(f)
	}
	if *feedURL != "" {
		var root *updater.TrustRoot
		if *rootPath != "" {
			rawRoot, err := os.ReadFile(*rootPath)
			if err != nil {
				return err
			}
			root, err = updater.VerifyTrustRootBytes(rawRoot, time.Now().UTC())
			if err != nil {
				return fmt.Errorf("invalid trust root: %w", err)
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		f, err := advisory.FetchSignedAdvisoryFeed(ctx, *feedURL, *cachePath, root, nil)
		if err != nil {
			return err
		}
		adv.AddFeed(f)
	}

	items := inventory.Scan(nil)
	findings := adv.EvaluateInventoryForOS(items, fam)
	if *asJSON {
		return printOut(map[string]any{
			"os_family":        fam,
			"components":       items,
			"findings":         findings,
			"updates_required": len(findings) > 0,
		}, true)
	}
	fmt.Printf("CVE Advisory Check (os=%s, components=%d, findings=%d)\n", fam, len(items), len(findings))
	if len(findings) == 0 {
		fmt.Println("  OK: no known vulnerabilities matched discovered versions.")
		return nil
	}
	for _, f := range findings {
		fix := ""
		if f.FixedVersion != "" {
			fix = " -> fixed in " + f.FixedVersion
		}
		fmt.Printf("  [%s/%s] %s %s%s (%s CVSS %.1f)\n", f.Severity, f.Confidence, f.Component, f.Version, fix, f.ID, f.CVSS)
		fmt.Printf("      %s\n", f.Summary)
		if f.UpgradeHint != "" {
			fmt.Printf("      update: %s\n", f.UpgradeHint)
		}
	}
	return nil
}

func cmdStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	sockPath := fs.String("socket", "/var/run/nlkfw/admin.sock", "Unix IPC socket path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	resp, err := sendUnixIPC(*sockPath, ipc.Request{ID: "cli-status", Op: "status"})
	if err != nil {
		return fmt.Errorf("failed to contact daemon at %s: %w", *sockPath, err)
	}
	if !resp.OK {
		return fmt.Errorf("daemon error: %s", resp.Error)
	}
	return printOut(resp.Data, true)
}

func cmdBan(args []string) error {
	fs := flag.NewFlagSet("ban", flag.ContinueOnError)
	sockPath := fs.String("socket", "/var/run/nlkfw/admin.sock", "Unix IPC socket path")
	dirStr := fs.String("direction", "both", "both | in")
	ttlStr := fs.String("ttl", "1h", "duration (e.g. 1h, 24h, 0 for permanent)")
	reason := fs.String("reason", "manual operator ban", "audit reason")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return fmt.Errorf("usage: nlkfw ban [--ttl 1h] [--direction both|in] [--reason ...] <ip|cidr>")
	}
	target := fs.Arg(0)
	pref, err := netip.ParsePrefix(target)
	if err != nil {
		a, aerr := netip.ParseAddr(target)
		if aerr != nil {
			return fmt.Errorf("invalid target IP/CIDR %q", target)
		}
		u := a.Unmap()
		pref = netip.PrefixFrom(u, u.BitLen())
	}
	dur, err := time.ParseDuration(*ttlStr)
	if err != nil || dur < 0 {
		return fmt.Errorf("invalid ttl %q", *ttlStr)
	}
	resp, err := sendUnixIPC(*sockPath, ipc.Request{
		ID: "cli-ban",
		Op: "apply_ban",
		Ban: &protocol.BanRequest{
			Target:    pref,
			Direction: protocol.Direction(*dirStr),
			Duration:  dur,
			Reason:    *reason,
			Source:    "cli",
		},
	})
	if err != nil {
		return err
	}
	if !resp.OK {
		return fmt.Errorf("ban refused: %s", resp.Error)
	}
	fmt.Printf("banned %s (direction=%s, ttl=%s)\n", pref, *dirStr, *ttlStr)
	return nil
}

func cmdUnban(args []string) error {
	fs := flag.NewFlagSet("unban", flag.ContinueOnError)
	sockPath := fs.String("socket", "/var/run/nlkfw/admin.sock", "Unix IPC socket path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return fmt.Errorf("usage: nlkfw unban <ip|cidr>")
	}
	resp, err := sendUnixIPC(*sockPath, ipc.Request{ID: "cli-unban", Op: "remove_ban", Target: fs.Arg(0)})
	if err != nil {
		return err
	}
	if !resp.OK {
		return fmt.Errorf("unban failed: %s", resp.Error)
	}
	fmt.Printf("unbanned %s\n", fs.Arg(0))
	return nil
}

func cmdExplainIP(args []string) error {
	fs := flag.NewFlagSet("explain-ip", flag.ContinueOnError)
	sockPath := fs.String("socket", "/var/run/nlkfw/admin.sock", "Unix IPC socket path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return fmt.Errorf("usage: nlkfw explain-ip <ip>")
	}
	resp, err := sendUnixIPC(*sockPath, ipc.Request{ID: "cli-explain-ip", Op: "explain_ip", Target: fs.Arg(0)})
	if err != nil {
		return err
	}
	if !resp.OK {
		return fmt.Errorf("explain-ip failed: %s", resp.Error)
	}
	return printOut(resp.Data, true)
}

func cmdReplay(args []string) error {
	fs := flag.NewFlagSet("replay", flag.ContinueOnError)
	logPath := fs.String("log", "", "path to historical log file")
	service := fs.String("service", "httpd", "log service type (httpd, json_ja4, sshd, mail, directadmin, modsecurity, coraza)")
	cfgPath := fs.String("config", "", "optional YAML policy file")
	asJSON := fs.Bool("json", false, "output JSON report")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *logPath == "" {
		return fmt.Errorf("--log is required")
	}
	pol := policy.DefaultPolicy()
	if *cfgPath != "" {
		eff, err := policy.Load(*cfgPath)
		if err != nil {
			return err
		}
		pol = eff.Policy
	}
	rep, err := core.ReplayLogFile(*logPath, *service, pol, nil, time.Now().UTC())
	if err != nil {
		return err
	}
	if *asJSON {
		return printOut(rep, true)
	}
	fmt.Printf("Shadow replay: %s (service=%s, lines=%d, events=%d, protected_skipped=%d, would_ban=%d)\n",
		rep.LogPath, rep.Service, rep.LinesRead, rep.EventsHit, rep.Protected, len(rep.WouldBan))
	for _, wb := range rep.WouldBan {
		fmt.Printf("  - %-18s %-8s score=%.1f layers=%d adv=%v (%s)\n", wb.IP, wb.Action, wb.Score, wb.Layers, wb.Advisories, wb.Reason)
	}
	return nil
}

func cmdRenderNft(args []string) error {
	fs := flag.NewFlagSet("render-nft", flag.ContinueOnError)
	mode := fs.String("mode", "native", "native | block_only | k8s_safe")
	withDocker := fs.Bool("docker", false, "include sample zero-config Docker bridge & subnet rules")
	if err := fs.Parse(args); err != nil {
		return err
	}
	p := policy.DefaultPolicy()
	p.Mode = *mode
	p.Ports.Inbound.TCP = []int{22, 80, 443}
	p.Ports.Outbound.TCP = []int{53, 80, 443}
	p.Limits.SynFlood = policy.SynFloodConfig{Enabled: true, Rate: 100, Burst: 200}
	p.Limits.PortFlood = []policy.PortFloodRule{{Port: 22, Proto: "tcp", Max: 6, Window: "60s", Action: "drop"}}
	p.Limits.ConnLimit = []policy.ConnLimitRule{{Port: 80, Max: 50}}
	wl := []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}
	bans := []protocol.BanRequest{{Target: netip.MustParsePrefix("203.0.113.5/32"), Direction: protocol.DirectionBoth, Duration: time.Hour}}
	feeds := map[string][]netip.Prefix{"sample": {netip.MustParsePrefix("198.51.100.0/24")}}
	var di docker.Info
	if *withDocker {
		di = docker.Info{
			Detected: true,
			Bridges:  []string{"br-a1b2c3d4e5f6", "docker0"},
			Subnets:  []netip.Prefix{netip.MustParsePrefix("172.17.0.0/16")},
		}
	}
	out, err := linuxfw.RenderNftRulesetWithDocker(p, wl, bans, feeds, *mode == "k8s_safe", di)
	if err != nil {
		return err
	}
	fmt.Print(out)
	return nil
}

type unixIPCProxy struct {
	sockPath string
	pol      policy.Policy
}

func (p unixIPCProxy) Handle(_ context.Context, req ipc.Request) ipc.Response {
	resp, err := sendUnixIPC(p.sockPath, req)
	if err == nil {
		return resp
	}
	if req.Op == "status" {
		host := osdetect.DetectHost(nil)
		dk := docker.Detect(nil)
		items := inventory.Scan(nil)
		finds := advisory.NewEngine().EvaluateInventoryForOS(items, host.OS.Family)
		return ipc.Response{ID: req.ID, OK: true, Data: map[string]any{
			"mode":         p.pol.Mode,
			"dry_run":      p.pol.DryRun,
			"ring_len":     0,
			"ring_dropped": 0,
			"tracked_ips":  0,
			"rejected":     0,
			"docker":       dk,
			"inventory":    items,
			"advisories":   finds,
		}}
	}
	return ipc.Response{ID: req.ID, OK: false, Error: "daemon unreachable at " + p.sockPath + ": " + err.Error()}
}

func cmdTop(args []string) error {
	fs := flag.NewFlagSet("top", flag.ContinueOnError)
	sockPath := fs.String("socket", "/var/run/nlkfw/admin.sock", "Unix IPC socket path")
	cfgPath := fs.String("config", "", "optional YAML policy file")
	interval := fs.Duration("interval", 2*time.Second, "refresh interval")
	once := fs.Bool("once", false, "print one frame and exit")
	noColor := fs.Bool("no-color", false, "disable ANSI colors")
	if err := fs.Parse(args); err != nil {
		return err
	}
	pol := policy.DefaultPolicy()
	if *cfgPath != "" {
		eff, err := policy.Load(*cfgPath)
		if err != nil {
			return err
		}
		pol = eff.Policy
	}
	proxy := unixIPCProxy{sockPath: *sockPath, pol: pol}
	host := osdetect.DetectHost(nil)

	renderOnce := func() {
		resp := proxy.Handle(context.Background(), ipc.Request{ID: "top", Op: "status"})
		snap := tui.Snapshot{Version: Version, Mode: pol.Mode, DryRun: pol.DryRun, UpdatedAt: time.Now().UTC()}
		if resp.OK {
			if raw, err := json.Marshal(resp.Data); err == nil {
				var st struct {
					Mode        string                `json:"mode"`
					DryRun      bool                  `json:"dry_run"`
					RingLen     int                   `json:"ring_len"`
					RingDropped uint64                `json:"ring_dropped"`
					TrackedIPs  int                   `json:"tracked_ips"`
					Rejected    uint64                `json:"rejected"`
					TopThreats  []correlate.IPSummary `json:"top_threats"`
					Docker      docker.Info           `json:"docker"`
					Advisories  []advisory.Finding    `json:"advisories"`
					Pending     *store.PendingConfirm `json:"pending"`
				}
				if json.Unmarshal(raw, &st) == nil {
					snap.Mode = st.Mode
					snap.DryRun = st.DryRun
					snap.RingLen = st.RingLen
					snap.RingDropped = st.RingDropped
					snap.TrackedIPs = st.TrackedIPs
					snap.Rejected = st.Rejected
					snap.TopThreats = st.TopThreats
					snap.Docker = st.Docker
					snap.Advisories = st.Advisories
					if st.Pending != nil {
						snap.PendingID = st.Pending.ID
					}
				}
			}
		}
		sc := auditcheck.Evaluate(auditcheck.Input{Policy: pol, Docker: snap.Docker, Findings: snap.Advisories, OSFamily: host.OS.Family})
		snap.Score = &sc
		fmt.Print(tui.RenderFrame(snap, !*once, !*noColor))
	}

	if *once {
		renderOnce()
		return nil
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	tick := time.NewTicker(*interval)
	defer tick.Stop()
	renderOnce()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
			renderOnce()
		}
	}
}

func cmdUI(args []string) error {
	fs := flag.NewFlagSet("ui", flag.ContinueOnError)
	listen := fs.String("listen", "127.0.0.1:9444", "listen address (defaults strictly to loopback)")
	sockPath := fs.String("socket", "/var/run/nlkfw/admin.sock", "Unix IPC socket path")
	cfgPath := fs.String("config", "", "optional YAML policy file")
	tokHash := fs.String("token-sha256", "", "optional SHA-256 hex Bearer/cookie auth token")
	if err := fs.Parse(args); err != nil {
		return err
	}
	pol := policy.DefaultPolicy()
	if *cfgPath != "" {
		eff, err := policy.Load(*cfgPath)
		if err != nil {
			return err
		}
		pol = eff.Policy
	}
	host := osdetect.DetectHost(nil)
	srv := ui.NewServer(ui.Config{
		TokenSHA256: *tokHash,
		Policy:      pol,
		OSFamily:    host.OS.Family,
	}, unixIPCProxy{sockPath: *sockPath, pol: pol})
	httpSrv := &http.Server{
		Addr:              *listen,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
	}
	fmt.Printf("Open Server Firewall Web Panel listening on http://%s (loopback-locked by default)\n", *listen)
	return httpSrv.ListenAndServe()
}

func cmdWAAP(args []string) error {
	if len(args) < 1 || args[0] != "analyze" {
		return fmt.Errorf("usage: nlkfw waap analyze --log <access.log> [--bola-threshold 5] [--json]")
	}
	fs := flag.NewFlagSet("waap analyze", flag.ContinueOnError)
	logPath := fs.String("log", "", "HTTP access log path")
	bola := fs.Int("bola-threshold", 5, "distinct object IDs per IP+route to flag BOLA")
	asJSON := fs.Bool("json", false, "output JSON report")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *logPath == "" {
		return fmt.Errorf("--log is required")
	}
	rep, err := waap.AnalyzeLogFile(*logPath, *bola)
	if err != nil {
		return err
	}
	if *asJSON {
		return printOut(rep, true)
	}
	fmt.Printf("WAAP Analysis: lines=%d api_routes=%d bola_findings=%d\n", rep.LinesRead, len(rep.APIEndpoints), len(rep.BOLAFindings))
	for _, ep := range rep.APIEndpoints {
		flagStr := ""
		if ep.ShadowRisk {
			flagStr = " [SHADOW_RISK]"
		}
		fmt.Printf("  - %-28s hits=%-5d 4xx=%-4d ips=%-4d ids=%-4d%s\n", ep.Route, ep.Hits, ep.Err4xx, ep.UniqueIPs, ep.UniqueIDs, flagStr)
	}
	for _, bf := range rep.BOLAFindings {
		fmt.Printf("  [BOLA] %s on %s (%d distinct IDs, %d 4xx)\n", bf.IP, bf.Route, bf.DistinctIDs, bf.Err4xx)
	}
	return nil
}

func cmdMalware(args []string) error {
	if len(args) < 1 || args[0] != "scan" {
		return fmt.Errorf("usage: nlkfw malware scan --dir <path> [--max-files 50000] [--json]")
	}
	fs := flag.NewFlagSet("malware scan", flag.ContinueOnError)
	dir := fs.String("dir", "", "web root directory to scan (read-only)")
	maxFiles := fs.Int("max-files", 50000, "maximum script files to scan")
	asJSON := fs.Bool("json", false, "output JSON report")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *dir == "" {
		return fmt.Errorf("--dir is required")
	}
	rep, err := malware.ScanDir(*dir, *maxFiles)
	if err != nil {
		return err
	}
	if *asJSON {
		return printOut(rep, true)
	}
	fmt.Printf("Malware Scan (read-only): dir=%s files=%d findings=%d\n", rep.RootDir, rep.FilesScanned, len(rep.Findings))
	for _, f := range rep.Findings {
		tenant := ""
		if f.Tenant != "" {
			tenant = " tenant=" + f.Tenant
		}
		fmt.Printf("  [%s] %s (%s)%s\n", f.Severity, f.Path, f.RuleID, tenant)
		fmt.Printf("      sha256=%s\n", f.SHA256)
	}
	return nil
}

func cmdRBL(args []string) error {
	if len(args) < 1 || args[0] != "check" {
		return fmt.Errorf("usage: nlkfw rbl check --ip <public-ipv4> [--json]")
	}
	fs := flag.NewFlagSet("rbl check", flag.ContinueOnError)
	ipStr := fs.String("ip", "", "public IPv4 address to check against DNSBL zones")
	asJSON := fs.Bool("json", false, "output JSON report")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	addr, err := netip.ParseAddr(*ipStr)
	if err != nil {
		return fmt.Errorf("invalid --ip %q", *ipStr)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	rep, err := reputation.CheckIPv4(ctx, addr, nil, nil)
	if err != nil {
		return err
	}
	if *asJSON {
		return printOut(rep, true)
	}
	fmt.Printf("RBL Reputation Check: %s (listed=%v)\n", rep.IP, rep.Listed)
	for _, z := range rep.Zones {
		st := "clean"
		if z.Listed {
			st = fmt.Sprintf("LISTED %v", z.Codes)
		} else if z.Error != "" {
			st = "error: " + z.Error
		}
		fmt.Printf("  - %-26s %s\n", z.Zone, st)
	}
	return nil
}

func cmdJails(args []string) error {
	if len(args) < 1 || args[0] != "list" {
		return fmt.Errorf("usage: nlkfw jails list [--json]")
	}
	fs := flag.NewFlagSet("jails list", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	defs := jails.DefaultJails()
	if *asJSON {
		return printOut(defs, true)
	}
	fmt.Printf("Built-in Fail2Ban-style jails: %d\n", len(defs))
	for _, j := range defs {
		fmt.Printf("  - %-16s retry=%-2d find=%-4s ban=%-4s inc=%v max=%s\n",
			j.Name, j.MaxRetry, j.FindTime, j.BanTime, j.BanTimeIncrement, j.MaxBanTime)
	}
	return nil
}

func cmdModSec(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: nlkfw modsec <status|tune> [args]")
	}
	switch args[0] {
	case "status":
		fs := flag.NewFlagSet("modsec status", flag.ContinueOnError)
		asJSON := fs.Bool("json", false, "output JSON")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		st := modsec.DetectStatus()
		if *asJSON {
			return printOut(st, true)
		}
		fmt.Printf("ModSecurity: installed=%v rule_engine=%s crs=%v config=%s\n",
			st.Installed, st.RuleEngine, st.CRSDetected, st.ConfigPath)
		return nil
	case "tune":
		fs := flag.NewFlagSet("modsec tune", flag.ContinueOnError)
		logPath := fs.String("log", "", "ModSecurity error or JSON audit log path")
		minIPs := fs.Int("min-ips", 5, "minimum unique IPs triggering a rule to suggest exclusion review")
		asJSON := fs.Bool("json", false, "output JSON")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *logPath == "" {
			return fmt.Errorf("--log is required")
		}
		f, err := os.Open(*logPath)
		if err != nil {
			return err
		}
		defer f.Close()
		var events []modsec.AuditEvent
		now := time.Now().UTC()
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64*1024), 1024*1024)
		for sc.Scan() {
			ln := sc.Text()
			if ev, ok := modsec.ParseJSONAuditLine(ln, now); ok {
				events = append(events, ev)
			} else if ev, ok := modsec.ParseErrorLine(ln, now); ok {
				events = append(events, ev)
			}
		}
		if err := sc.Err(); err != nil {
			return err
		}
		sugs := modsec.SuggestExclusions(events, *minIPs)
		if *asJSON {
			return printOut(sugs, true)
		}
		fmt.Printf("ModSecurity CRS Tuning: parsed=%d suggestions=%d\n", len(events), len(sugs))
		for _, sg := range sugs {
			fmt.Printf("  [%s] rule=%s hits=%d unique_ips=%d -> %s\n", sg.Category, sg.RuleID, sg.Hits, sg.UniqueIPs, sg.Snippet)
		}
		return nil
	default:
		return fmt.Errorf("usage: nlkfw modsec <status|tune> [args]")
	}
}

func cmdSysctl(args []string) error {
	if len(args) < 1 || args[0] != "check" {
		return fmt.Errorf("usage: osfw sysctl check [--dropin] [--json]")
	}
	fs := flag.NewFlagSet("sysctl check", flag.ContinueOnError)
	dropin := fs.Bool("dropin", false, "print /etc/sysctl.d/99-osfw-hardening.conf snippet for weak parameters")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	checks := hardening.CheckSysctl(nil)
	if *dropin {
		fmt.Print(hardening.RenderSysctlDropIn(checks))
		return nil
	}
	if *asJSON {
		return printOut(checks, true)
	}
	if len(checks) == 0 {
		fmt.Println("No /proc/sys entries available on this OS.")
		return nil
	}
	for _, c := range checks {
		st := "OK"
		if !c.OK {
			st = "WARN"
		}
		fmt.Printf("  [%-4s] %-38s = %-3s (want %v)\n", st, c.Key, c.Current, c.Expected)
		if !c.OK {
			fmt.Printf("         -> %s\n", c.FixCmd)
		}
	}
	return nil
}

func cmdOutbound(args []string) error {
	if len(args) < 1 || args[0] != "check" {
		return fmt.Errorf("usage: osfw outbound check [--json]")
	}
	fs := flag.NewFlagSet("outbound check", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	finds := outbound.ScanLive()
	if *asJSON {
		return printOut(finds, true)
	}
	fmt.Printf("Outbound C2/Miner Check: suspicious=%d\n", len(finds))
	for _, f := range finds {
		fmt.Printf("  [%s/%s] local:%d -> %s:%d uid=%s (%s)\n",
			f.Severity, f.Category, f.LocalPort, f.RemoteIP, f.RemotePort, f.UID, f.Reason)
	}
	return nil
}

func cmdFIM(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: osfw fim <init|check> [flags]")
	}
	sub := args[0]
	fs := flag.NewFlagSet("fim "+sub, flag.ContinueOnError)
	pathsFlag := fs.String("paths", "/etc/nlkfw,/etc/ssh", "comma-separated paths to baseline")
	outPath := fs.String("out", "/var/lib/nlkfw/fim.json", "baseline JSON output path")
	basePath := fs.String("baseline", "/var/lib/nlkfw/fim.json", "baseline JSON path to compare")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	switch sub {
	case "init":
		var roots []string
		for _, p := range strings.Split(*pathsFlag, ",") {
			if p = strings.TrimSpace(p); p != "" {
				roots = append(roots, p)
			}
		}
		b, skipped, err := fim.BuildBaseline(roots, 0)
		if err != nil {
			return err
		}
		if err := fim.SaveBaseline(*outPath, b); err != nil {
			return err
		}
		if *asJSON {
			return printOut(map[string]any{"ok": true, "baseline": *outPath, "files": len(b.Files), "skipped": skipped}, true)
		}
		fmt.Printf("FIM baseline saved: %s (files=%d skipped=%d)\n", *outPath, len(b.Files), skipped)
		return nil
	case "check":
		b, err := fim.LoadBaseline(*basePath)
		if err != nil {
			return err
		}
		rep, err := fim.Verify(b, 0)
		if err != nil {
			return err
		}
		if *asJSON {
			return printOut(rep, true)
		}
		fmt.Printf("FIM Check: ok=%v baseline=%d current=%d changes=%d\n", rep.OK, rep.Baseline, rep.Current, len(rep.Changes))
		for _, c := range rep.Changes {
			fmt.Printf("  [%-8s/%-12s] %s (%s)\n", c.Severity, c.Kind, c.Path, c.Detail)
		}
		return nil
	default:
		return fmt.Errorf("unknown fim subcommand %q (expected init|check)", sub)
	}
}

func cmdPersist(args []string) error {
	if len(args) < 1 || args[0] != "check" {
		return fmt.Errorf("usage: osfw persist check [--json]")
	}
	fs := flag.NewFlagSet("persist check", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	finds := persist.ScanLive()
	if *asJSON {
		return printOut(finds, true)
	}
	fmt.Printf("Persistence & Staging Check: findings=%d\n", len(finds))
	for _, f := range finds {
		fmt.Printf("  [%-8s/%-15s] %s:%d %s\n", f.Severity, f.Category, f.Path, f.Line, f.Detail)
	}
	return nil
}

func cmdTLS(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: osfw tls <check|ports> [flags]")
	}
	sub := args[0]
	fs := flag.NewFlagSet("tls "+sub, flag.ContinueOnError)
	target := fs.String("target", "", "host:port endpoint to inspect (for check)")
	serverName := fs.String("servername", "", "optional TLS SNI override")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	switch sub {
	case "check":
		if *target == "" {
			return fmt.Errorf("--target is required (e.g. openserverfirewall.com:443)")
		}
		rep, err := tlscheck.InspectTLS(*target, *serverName, 5*time.Second)
		if err != nil {
			return err
		}
		if *asJSON {
			return printOut(rep, true)
		}
		fmt.Printf("TLS Check [%s]: %s | %s | expires in %d days (%s)\n",
			rep.Severity, rep.Target, rep.TLSVersion, rep.DaysRemaining, rep.NotAfter.Format("2006-01-02"))
		return nil
	case "ports":
		finds := tlscheck.ScanLiveExposedPorts()
		if *asJSON {
			return printOut(finds, true)
		}
		fmt.Printf("Exposed Sensitive Ports Check: findings=%d\n", len(finds))
		for _, f := range finds {
			fmt.Printf("  [%-8s] %s:%d (%s) -> %s\n", f.Severity, f.Addr, f.Port, f.Service, f.Advice)
		}
		return nil
	default:
		return fmt.Errorf("unknown tls subcommand %q (expected check|ports)", sub)
	}
}

func cmdMail(args []string) error {
	if len(args) < 1 || args[0] != "check" {
		return fmt.Errorf("usage: osfw mail check --domain <example.com> [--selector default] [--queue /var/spool/postfix/active] [--json]")
	}
	fs := flag.NewFlagSet("mail check", flag.ContinueOnError)
	domain := fs.String("domain", "", "domain name to inspect (MX/SPF/DMARC/DKIM)")
	selector := fs.String("selector", "", "optional DKIM selector (e.g. default)")
	queueDir := fs.String("queue", "", "optional local mail queue spool dir")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *domain == "" {
		return fmt.Errorf("--domain is required")
	}
	rep := mailcheck.InspectDomain(context.Background(), *domain, *selector, 5*time.Second)
	if *queueDir != "" {
		qc := mailcheck.CheckMailQueue(*queueDir)
		rep.Checks = append(rep.Checks, qc)
		if qc.Status == "fail" {
			rep.OK = false
		}
	}
	if *asJSON {
		return printOut(rep, true)
	}
	fmt.Printf("Mail Security Check [%s]: ok=%v\n", rep.Domain, rep.OK)
	for _, c := range rep.Checks {
		fmt.Printf("  [%-4s] %-14s %s\n", strings.ToUpper(c.Status), c.ID, c.Detail)
		if c.Fix != "" {
			fmt.Printf("         -> %s\n", c.Fix)
		}
	}
	return nil
}

func cmdContainer(args []string) error {
	if len(args) < 1 || args[0] != "audit" {
		return fmt.Errorf("usage: osfw container audit [--file inspect.json] [--json]")
	}
	fs := flag.NewFlagSet("container audit", flag.ContinueOnError)
	file := fs.String("file", "", "optional docker inspect JSON file")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	var finds []containercheck.Finding
	var err error
	if *file != "" {
		raw, rerr := os.ReadFile(*file)
		if rerr != nil {
			return rerr
		}
		finds, err = containercheck.AnalyzeInspectJSON(raw)
	} else {
		var hasDocker bool
		finds, hasDocker, err = containercheck.ScanLive(context.Background())
		if !hasDocker {
			if *asJSON {
				return printOut([]containercheck.Finding{}, true)
			}
			fmt.Println("Container Audit: docker CLI not found on this host.")
			return nil
		}
	}
	if err != nil {
		return err
	}
	if *asJSON {
		return printOut(finds, true)
	}
	fmt.Printf("Container Security Audit: findings=%d\n", len(finds))
	for _, f := range finds {
		fmt.Printf("  [%-8s] %-18s %-16s %s\n", f.Severity, f.Container, f.Rule, f.Detail)
		fmt.Printf("             -> %s\n", f.Fix)
	}
	return nil
}

func cmdIncident(args []string) error {
	if len(args) < 1 || args[0] != "collect" {
		return fmt.Errorf("usage: osfw incident collect --out <bundle.tar.gz> [--audit /var/log/nlkfw/audit.jsonl] [--tail 500] [--json]")
	}
	fs := flag.NewFlagSet("incident collect", flag.ContinueOnError)
	outPath := fs.String("out", "osfw-incident.tar.gz", "output .tar.gz bundle path")
	auditPath := fs.String("audit", "", "optional audit.jsonl path to include tail")
	tailLines := fs.Int("tail", 500, "max audit log lines to include")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	sum, err := incident.Collect(context.Background(), incident.Options{
		OutputPath: *outPath,
		AuditPath:  *auditPath,
		TailLines:  *tailLines,
		Version:    Version,
	})
	if err != nil {
		return err
	}
	if *asJSON {
		return printOut(sum, true)
	}
	fmt.Printf("Incident Bundle Created: %s\n  SHA-256: %s\n  outbound=%d persist=%d exposed_ports=%d containers=%d audit_lines=%d\n",
		sum.BundlePath, sum.BundleSHA256, sum.OutboundCount, sum.PersistCount, sum.ExposedCount, sum.ContainerCount, sum.AuditTailLines)
	return nil
}

func cmdHub(args []string) error {
	if len(args) < 1 || args[0] != "serve" {
		return fmt.Errorf("usage: osfw hub serve --listen 127.0.0.1:9450 --token-sha256 <64-hex> [--tls-cert cert.pem --tls-key key.pem]")
	}
	fs := flag.NewFlagSet("hub serve", flag.ContinueOnError)
	listen := fs.String("listen", "127.0.0.1:9450", "hub listen address (use TLS for non-loopback)")
	tokenSHA := fs.String("token-sha256", "", "required 64-hex SHA-256 digest of hub bearer token")
	tlsCert := fs.String("tls-cert", "", "optional TLS certificate PEM path")
	tlsKey := fs.String("tls-key", "", "optional TLS private key PEM path")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if len(*tokenSHA) != 64 {
		return fmt.Errorf("--token-sha256 must be a 64-character hex SHA-256 digest")
	}
	host, _, err := net.SplitHostPort(*listen)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	isLoopback := host == "localhost" || (ip != nil && ip.IsLoopback())
	if !isLoopback && (*tlsCert == "" || *tlsKey == "") {
		return fmt.Errorf("refusing non-loopback hub without --tls-cert and --tls-key")
	}
	srv := &http.Server{
		Addr:              *listen,
		Handler:           hub.NewServer(hub.Config{TokenSHA256: *tokenSHA}).Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	fmt.Printf("OSFW Fleet Hub listening on %s (tls=%v)\n", *listen, *tlsCert != "")
	if *tlsCert != "" && *tlsKey != "" {
		return srv.ListenAndServeTLS(*tlsCert, *tlsKey)
	}
	return srv.ListenAndServe()
}

func cmdSelfCheck(args []string) error {
	fs := flag.NewFlagSet("self-check", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "policy YAML file path to check permissions")
	statePath := fs.String("state", "", "state.json path to check permissions")
	auditPath := fs.String("audit", "", "audit.jsonl path to verify SHA-256 chain")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	rep := selfcheck.Verify(selfcheck.Options{
		ConfigPath: *cfgPath,
		StatePath:  *statePath,
		AuditPath:  *auditPath,
	})
	if *asJSON {
		return printOut(rep, true)
	}
	fmt.Printf("OSFW Self-Check: ok=%v [pass=%d warn=%d fail=%d]\n", rep.OK, rep.Passed, rep.Warns, rep.Failed)
	for _, it := range rep.Items {
		fmt.Printf("  [%-4s] %-14s %s\n", it.Status, it.ID, it.Detail)
		if it.Fix != "" {
			fmt.Printf("         -> %s\n", it.Fix)
		}
	}
	return nil
}
