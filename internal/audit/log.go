package audit

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

var genesisHash = strings.Repeat("0", 64)

// Entry is a single tamper-evident record in the append-only audit log.
type Entry struct {
	Seq       uint64         `json:"seq"`
	Timestamp time.Time      `json:"timestamp"`
	Category  string         `json:"category"`
	Action    string         `json:"action"`
	Actor     string         `json:"actor"`
	Target    string         `json:"target"`
	Detail    map[string]any `json:"detail,omitempty"`
	PrevHash  string         `json:"prev_hash"`
	Hash      string         `json:"hash"`
}

func computeHash(e Entry) (string, error) {
	e.Hash = ""
	raw, err := json.Marshal(e)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// Log writes hash-chained JSONL audit entries to disk with fsync durability.
type Log struct {
	mu       sync.Mutex
	file     *os.File
	seq      uint64
	lastHash string
}

// Open opens or creates an audit log file, validating existing tail state.
func Open(path string) (*Log, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create audit log dir: %w", err)
	}
	seq := uint64(0)
	lastHash := genesisHash

	if info, err := os.Stat(path); err == nil && info.Size() > 0 {
		entries, err := verifyFile(path)
		if err != nil {
			return nil, fmt.Errorf("existing audit log integrity failure: %w", err)
		}
		seq = uint64(entries.count)
		lastHash = entries.lastHash
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open audit log: %w", err)
	}
	return &Log{
		file:     f,
		seq:      seq,
		lastHash: lastHash,
	}, nil
}

// Append writes a new hash-chained entry and fsyncs the file.
func (l *Log) Append(category, action, actor, target string, detail map[string]any) (Entry, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file == nil {
		return Entry{}, errors.New("audit log is closed")
	}

	e := Entry{
		Seq:       l.seq + 1,
		Timestamp: time.Now().UTC().Truncate(time.Nanosecond),
		Category:  category,
		Action:    action,
		Actor:     actor,
		Target:    target,
		Detail:    detail,
		PrevHash:  l.lastHash,
	}
	h, err := computeHash(e)
	if err != nil {
		return Entry{}, fmt.Errorf("hash audit entry: %w", err)
	}
	e.Hash = h

	line, err := json.Marshal(e)
	if err != nil {
		return Entry{}, err
	}
	line = append(line, '\n')
	if _, err := l.file.Write(line); err != nil {
		return Entry{}, fmt.Errorf("write audit entry: %w", err)
	}
	if err := l.file.Sync(); err != nil {
		return Entry{}, fmt.Errorf("sync audit entry: %w", err)
	}
	l.seq = e.Seq
	l.lastHash = e.Hash
	return e, nil
}

// Close closes the underlying audit log file.
func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file == nil {
		return nil
	}
	err := l.file.Close()
	l.file = nil
	return err
}

type verifyResult struct {
	count    int
	lastHash string
}

func verifyFile(path string) (verifyResult, error) {
	f, err := os.Open(path)
	if err != nil {
		return verifyResult{}, err
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)

	expectedSeq := uint64(1)
	expectedPrev := genesisHash
	count := 0
	lineNo := 0

	for sc.Scan() {
		lineNo++
		raw := strings.TrimSpace(sc.Text())
		if raw == "" {
			continue
		}
		var e Entry
		dec := json.NewDecoder(strings.NewReader(raw))
		dec.UseNumber()
		if err := dec.Decode(&e); err != nil {
			return verifyResult{}, fmt.Errorf("line %d invalid JSON: %w", lineNo, err)
		}
		if err := dec.Decode(&struct{}{}); err != io.EOF {
			return verifyResult{}, fmt.Errorf("line %d trailing JSON data", lineNo)
		}
		if e.Seq != expectedSeq {
			return verifyResult{}, fmt.Errorf("line %d seq mismatch: got %d want %d", lineNo, e.Seq, expectedSeq)
		}
		if e.PrevHash != expectedPrev {
			return verifyResult{}, fmt.Errorf("line %d prev_hash mismatch", lineNo)
		}
		wantHash, err := computeHash(e)
		if err != nil {
			return verifyResult{}, fmt.Errorf("line %d hash compute failed: %w", lineNo, err)
		}
		if e.Hash != wantHash {
			return verifyResult{}, fmt.Errorf("line %d hash mismatch (tampered)", lineNo)
		}
		expectedSeq++
		expectedPrev = e.Hash
		count++
	}
	if err := sc.Err(); err != nil {
		return verifyResult{}, err
	}
	return verifyResult{count: count, lastHash: expectedPrev}, nil
}

// Verify checks the entire hash chain of the audit log file at path.
func Verify(path string) (int, error) {
	res, err := verifyFile(path)
	if err != nil {
		return 0, err
	}
	return res.count, nil
}
