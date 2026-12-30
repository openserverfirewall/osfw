package main

import (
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
		rootRaw, err := os.ReadFile(*rootPath)
		if err != nil {
			return err
		}
		var root updater.TrustRoot
		if err := json.Unmarshal(rootRaw, &root); err != nil {
			return err
		}
		raw, err := os.ReadFile(*manifestPath)
		if err != nil {
			return err
		}
		if *channel == "feed" {
			g, err := whitelist.New(whitelist.Config{IncludeLoopback: true})
			if err != nil {
				return err
			}
			vf, err := updater.VerifyFeedBundle(raw, &root, g, updater.FeedPolicy{
				MaxEntries:    250000,
				MaxDeltaRatio: 0.5,
				MaxRegexLen:   512,
				MaxSignatures: 5000,
			}, 0, 0, time.Now().UTC())
			if err != nil {
				return err
			}
			return printOut(map[string]any{"valid": true, "feed": vf.FeedName, "version": vf.Version, "cidrs": len(vf.DenyCIDRs)}, *asJSON)
		}
		var m updater.BinaryManifest
		if err := json.Unmarshal(raw, &m); err != nil {
			return err
		}
		st, err := store.Open(*statePath)
		if err != nil {
			return err
		}
		snap := st.Get()
		ready, err := updater.VerifyBinaryManifest(&m, &root, updater.BinaryPolicy{
			SoakPeriod:           72 * time.Hour,
			AllowEmergencyBypass: false,
			Track:                "stable",
		}, snap.Updater.CurrentBinarySeq, snap.Updater.FirstSeen[m.Version], time.Now().UTC())
		if err != nil {
			return err
		}
		return printOut(map[string]any{"valid": true, "version": m.Version, "seq": m.Seq, "ready_to_apply": ready}, *asJSON)
	default:
		return fmt.Errorf("unknown update subcommand %q", sub)
	}
}
