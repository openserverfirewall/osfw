package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/nlksoft/nlkfw/internal/audit"
	"github.com/nlksoft/nlkfw/internal/policy"
	"github.com/nlksoft/nlkfw/internal/store"
	"github.com/nlksoft/nlkfw/internal/updater"
	"github.com/nlksoft/nlkfw/internal/whitelist"
)

const Version = "0.1.0-m1"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	var err error
	switch os.Args[1] {
	case "version":
		fmt.Printf("nlkfw %s\n", Version)
	case "config":
		err = cmdConfig(os.Args[2:])
	case "import":
		err = cmdImport(os.Args[2:])
	case "audit":
		err = cmdAudit(os.Args[2:])
	case "update":
		err = cmdUpdate(os.Args[2:])
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: nlkfw <version|config|import|audit|update> [args]")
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
	if len(args) < 1 || args[0] != "csf" {
		return fmt.Errorf("usage: nlkfw import csf --dir /etc/csf [--out nlkfw.yaml] [--json]")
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
	if len(args) < 1 || args[0] != "verify" {
		return fmt.Errorf("usage: nlkfw audit verify --file <audit.jsonl>")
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
