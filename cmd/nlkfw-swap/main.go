package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

type swapOptions struct {
	LivePath       string
	StagedPath     string
	ExpectedSHA256 string
	HealthCheck    func() error
}

func executeSwap(opts swapOptions) error {
	if opts.LivePath == "" || opts.StagedPath == "" || opts.ExpectedSHA256 == "" {
		return errors.New("live path, staged path, and expected sha256 are required")
	}

	stagedBytes, err := os.ReadFile(opts.StagedPath)
	if err != nil {
		return fmt.Errorf("read staged binary: %w", err)
	}
	sum := sha256.Sum256(stagedBytes)
	gotHex := hex.EncodeToString(sum[:])
	wantHex := strings.ToLower(strings.TrimSpace(opts.ExpectedSHA256))
	if subtle.ConstantTimeCompare([]byte(gotHex), []byte(wantHex)) != 1 {
		return fmt.Errorf("staged binary sha256 mismatch: got %s want %s", gotHex, wantHex)
	}

	prevPath := opts.LivePath + ".prev"
	// Rename live binary aside first (handles Windows locked .exe semantics cleanly once process exits).
	if _, err := os.Stat(opts.LivePath); err == nil {
		_ = os.Remove(prevPath)
		if err := os.Rename(opts.LivePath, prevPath); err != nil {
			return fmt.Errorf("move live binary to .prev: %w", err)
		}
	}

	if err := os.Rename(opts.StagedPath, opts.LivePath); err != nil {
		// Attempt to restore previous binary immediately
		_ = os.Rename(prevPath, opts.LivePath)
		return fmt.Errorf("install staged binary: %w", err)
	}

	if opts.HealthCheck != nil {
		if err := opts.HealthCheck(); err != nil {
			failedPath := opts.LivePath + ".failed"
			_ = os.Remove(failedPath)
			_ = os.Rename(opts.LivePath, failedPath)
			if rerr := os.Rename(prevPath, opts.LivePath); rerr != nil {
				return fmt.Errorf("health check failed (%v) AND rollback failed (%v)", err, rerr)
			}
			return fmt.Errorf("health check failed; rolled back to %s: %w", prevPath, err)
		}
	}
	return nil
}

func main() {
	live := flag.String("live", "", "path to live nlkfw binary")
	staged := flag.String("staged", "", "path to verified staged binary")
	sha := flag.String("sha256", "", "expected hex SHA-256 of staged binary")
	healthCmd := flag.String("health-cmd", "", "optional health check command (runs live binary with 'version')")
	timeout := flag.Duration("health-timeout", 60*time.Second, "health check timeout")
	flag.Parse()

	opts := swapOptions{
		LivePath:       *live,
		StagedPath:     *staged,
		ExpectedSHA256: *sha,
	}
	if *healthCmd != "" {
		opts.HealthCheck = func() error {
			deadline := time.Now().Add(*timeout)
			var lastErr error
			for time.Now().Before(deadline) {
				cmd := exec.Command(*live, "version")
				if err := cmd.Run(); err == nil {
					return nil
				} else {
					lastErr = err
				}
				time.Sleep(500 * time.Millisecond)
			}
			return lastErr
		}
	}
	if err := executeSwap(opts); err != nil {
		fmt.Fprintf(os.Stderr, "nlkfw-swap error: %v\n", err)
		os.Exit(1)
	}
	fmt.Println("swap complete")
}
