package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/openserverfirewall/osfw/internal/updater"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: nlkfw-sign <init|sign|merge|verify> [flags]")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "init":
		err = cmdInit(os.Args[2:])
	case "sign":
		err = cmdSign(os.Args[2:])
	case "merge":
		err = cmdMerge(os.Args[2:])
	case "verify":
		err = cmdVerify(os.Args[2:])
	default:
		err = fmt.Errorf("unknown subcommand %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func cmdInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	keyID := fs.String("key-id", "", "key identifier")
	privOut := fs.String("priv", "", "private key output path")
	pubOut := fs.String("pub", "", "public key JSON output path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *keyID == "" || *privOut == "" || *pubOut == "" {
		return fmt.Errorf("--key-id, --priv, and --pub are required")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	if err := os.WriteFile(*privOut, []byte(base64.StdEncoding.EncodeToString(priv)+"\n"), 0o600); err != nil {
		return err
	}
	entry := updater.KeyEntry{
		KeyID:     *keyID,
		PublicKey: base64.StdEncoding.EncodeToString(pub),
	}
	raw, _ := json.MarshalIndent(entry, "", "  ")
	return os.WriteFile(*pubOut, append(raw, '\n'), 0o644)
}

func cmdSign(args []string) error {
	fs := flag.NewFlagSet("sign", flag.ContinueOnError)
	inPath := fs.String("in", "", "input JSON file to sign")
	keyID := fs.String("key-id", "", "key identifier")
	privPath := fs.String("priv", "", "base64 ed25519 private key file")
	sigOut := fs.String("sig-out", "", "detached partial signature JSON output path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	raw, err := os.ReadFile(*inPath)
	if err != nil {
		return err
	}
	payload, err := updater.CanonicalJSONBytesWithoutSignatures(raw)
	if err != nil {
		return err
	}
	privB64, err := os.ReadFile(*privPath)
	if err != nil {
		return err
	}
	privBytes, err := base64.StdEncoding.DecodeString(string(trimSpace(privB64)))
	if err != nil {
		return err
	}
	sig, err := updater.SignPayload(payload, *keyID, ed25519.PrivateKey(privBytes))
	if err != nil {
		return err
	}
	out, _ := json.MarshalIndent(sig, "", "  ")
	return os.WriteFile(*sigOut, append(out, '\n'), 0o644)
}

func cmdMerge(args []string) error {
	fs := flag.NewFlagSet("merge", flag.ContinueOnError)
	inPath := fs.String("in", "", "input JSON file")
	outPath := fs.String("out", "", "output JSON file with merged signatures")
	if err := fs.Parse(args); err != nil {
		return err
	}
	sigFiles := fs.Args()
	if *inPath == "" || *outPath == "" || len(sigFiles) == 0 {
		return fmt.Errorf("--in, --out, and at least one signature file are required")
	}
	raw, err := os.ReadFile(*inPath)
	if err != nil {
		return err
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return err
	}
	var merged []updater.Signature
	if existing, ok := obj["signatures"]; ok && existing != nil {
		b, err := json.Marshal(existing)
		if err != nil {
			return fmt.Errorf("re-marshal existing signatures: %w", err)
		}
		if err := json.Unmarshal(b, &merged); err != nil {
			return fmt.Errorf("parse existing signatures: %w", err)
		}
	}
	seen := make(map[string]bool)
	for _, s := range merged {
		seen[s.KeyID] = true
	}
	for _, sf := range sigFiles {
		sb, err := os.ReadFile(sf)
		if err != nil {
			return err
		}
		var sig updater.Signature
		if err := json.Unmarshal(sb, &sig); err != nil {
			return fmt.Errorf("parse signature %s: %w", sf, err)
		}
		if !seen[sig.KeyID] {
			merged = append(merged, sig)
			seen[sig.KeyID] = true
		}
	}
	obj["signatures"] = merged
	out, err := json.MarshalIndent(obj, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(*outPath, append(out, '\n'), 0o644)
}

func cmdVerify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	inPath := fs.String("in", "", "signed JSON file")
	rootPath := fs.String("root", "", "trust_roots.json path")
	channel := fs.String("channel", "binary", "binary | feed")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *inPath == "" || *rootPath == "" {
		return fmt.Errorf("--in and --root are required")
	}
	rootRaw, err := os.ReadFile(*rootPath)
	if err != nil {
		return err
	}
	root, err := updater.VerifyTrustRootBytes(rootRaw, time.Now().UTC())
	if err != nil {
		return fmt.Errorf("invalid trust root: %w", err)
	}
	raw, err := os.ReadFile(*inPath)
	if err != nil {
		return err
	}
	var sigHolder struct {
		Signatures []updater.Signature `json:"signatures"`
	}
	if err := json.Unmarshal(raw, &sigHolder); err != nil {
		return err
	}
	payload, err := updater.CanonicalJSONBytesWithoutSignatures(raw)
	if err != nil {
		return err
	}
	if *channel == "feed" {
		return updater.VerifyThreshold(payload, sigHolder.Signatures, root.FeedKeys, root.FeedThreshold)
	}
	return updater.VerifyThreshold(payload, sigHolder.Signatures, root.RootKeys, root.Threshold)
}

func trimSpace(b []byte) []byte {
	start, end := 0, len(b)
	for start < end && (b[start] == ' ' || b[start] == '\t' || b[start] == '\r' || b[start] == '\n') {
		start++
	}
	for end > start && (b[end-1] == ' ' || b[end-1] == '\t' || b[end-1] == '\r' || b[end-1] == '\n') {
		end--
	}
	return b[start:end]
}
