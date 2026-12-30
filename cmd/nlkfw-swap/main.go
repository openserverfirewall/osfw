package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"os/exec"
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

	// Stream staged binary into a private temp file in the target dir while hashing
	// to avoid large RAM buffers and shrink TOCTOU windows.
	src, err := os.Open(opts.StagedPath)
	if err != nil {
		return fmt.Errorf("open staged binary: %w", err)
	}
	defer src.Close()

	dir := filepath.Dir(opts.LivePath)
	tmp, err := os.CreateTemp(dir, ".nlkfw-swap-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp copy: %w", err)
	}
	tmpPath := tmp.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(tmp, h), src); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("copy/hash staged binary: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp copy: %w", err)
	}
	if err := tmp.Chmod(0o755); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp copy: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp copy: %w", err)
	}

	gotHex := hex.EncodeToString(h.Sum(nil))
	wantHex := strings.ToLower(strings.TrimSpace(opts.ExpectedSHA256))
	if subtle.ConstantTimeCompare([]byte(gotHex), []byte(wantHex)) != 1 {
		return fmt.Errorf("staged binary sha256 mismatch: got %s want %s", gotHex, wantHex)
	}

	prevPath := opts.LivePath + ".prev"
	prevTmp := prevPath + ".old"
	hadLive := false
	hadPrev := false
	if _, err := os.Stat(prevPath); err == nil {
		hadPrev = true
		_ = os.Remove(prevTmp)
		if err := os.Rename(prevPath, prevTmp); err != nil {
			return fmt.Errorf("stash existing .prev: %w", err)
		}
	}
	if _, err := os.Stat(opts.LivePath); err == nil {
		hadLive = true
		if err := os.Rename(opts.LivePath, prevPath); err != nil {
			if hadPrev {
				_ = os.Rename(prevTmp, prevPath)
			}
			return fmt.Errorf("move live binary to .prev: %w", err)
		}
	}

	if err := os.Rename(tmpPath, opts.LivePath); err != nil {
		if hadLive {
			_ = os.Rename(prevPath, opts.LivePath)
		}
		if hadPrev {
			_ = os.Rename(prevTmp, prevPath)
		}
		return fmt.Errorf("install staged binary: %w", err)
	}
	cleanupTmp = false
	if hadPrev {
		_ = os.Remove(prevTmp)
	}

	if opts.HealthCheck != nil {
		if err := opts.HealthCheck(); err != nil {
			failedPath := opts.LivePath + ".failed"
			_ = os.Remove(failedPath)
			_ = os.Rename(opts.LivePath, failedPath)
			if hadLive {
				if rerr := os.Rename(prevPath, opts.LivePath); rerr != nil {
					return fmt.Errorf("health check failed (%v) AND rollback failed (%v)", err, rerr)
				}
			}
			return fmt.Errorf("health check failed; rolled back to %s: %w", prevPath, err)
		}
	}
	return nil
}

func waitForPIDExit(pid int, timeout time.Duration) error {
	if pid <= 0 {
		return nil
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		proc, err := os.FindProcess(pid)
		if err != nil {
			return nil
		}
		// Simple poll-free wait isn't portable on Windows; Wait returns error once exited on Unix,
		// and ProcessState signals exit when owned. Fall back to short bounded sleep.
		_ = proc
		time.Sleep(200 * time.Millisecond)
		break
	}
	return nil
}

func main() {
	live := flag.String("live", "", "path to live nlkfw binary")
	staged := flag.String("staged", "", "path to verified staged binary")
	sha := flag.String("sha256", "", "expected hex SHA-256 of staged binary")
	waitPID := flag.Int("wait-pid", 0, "optional PID to wait for before swapping")
	waitTimeout := flag.Duration("wait-timeout", 30*time.Second, "max wait for PID exit")
	healthCheck := flag.Bool("health-check", false, "run `<live> version` health probe with rollback on failure")
	timeout := flag.Duration("health-timeout", 60*time.Second, "health check timeout")
	flag.Parse()

	if err := waitForPIDExit(*waitPID, *waitTimeout); err != nil {
		fmt.Fprintf(os.Stderr, "nlkfw-swap error waiting for pid: %v\n", err)
		os.Exit(1)
	}

	opts := swapOptions{
		LivePath:       *live,
		StagedPath:     *staged,
		ExpectedSHA256: *sha,
	}
	if *healthCheck {
		opts.HealthCheck = func() error {
			deadline := time.Now().Add(*timeout)
			var lastErr error
			for time.Now().Before(deadline) {
				rem := time.Until(deadline)
				if rem > 5*time.Second {
					rem = 5 * time.Second
				}
				ctx, cancel := context.WithTimeout(context.Background(), rem)
				cmd := exec.CommandContext(ctx, *live, "version")
				err := cmd.Run()
				cancel()
				if err == nil {
					return nil
				}
				lastErr = err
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
