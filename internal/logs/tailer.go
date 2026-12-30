package logs

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"strings"
)

const fingerprintLen = 64

// Tailer reads appended lines from a log file across copytruncate and rename rotations.
type Tailer struct {
	path         string
	maxLineBytes int
	offset       int64
	fileID       string
	headDigest   string
	partial      string
}

func NewTailer(path string, maxLineBytes int) *Tailer {
	if maxLineBytes <= 0 {
		maxLineBytes = 65536
	}
	return &Tailer{path: path, maxLineBytes: maxLineBytes}
}

func readHeadDigest(f *os.File) string {
	buf := make([]byte, fingerprintLen)
	n, _ := f.ReadAt(buf, 0)
	if n == 0 {
		return ""
	}
	sum := sha256.Sum256(buf[:n])
	return hex.EncodeToString(sum[:8])
}

// Poll returns newly appended complete lines since the previous call.
// Missing files return (nil, nil) without error.
func (t *Tailer) Poll() ([]string, error) {
	info, err := os.Stat(t.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			t.offset = 0
			t.fileID = ""
			t.headDigest = ""
			t.partial = ""
			return nil, nil
		}
		return nil, err
	}

	f, err := os.Open(t.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()

	id := fileIdentity(info)
	head := readHeadDigest(f)
	rotated := false
	if id != "" && t.fileID != "" && id != t.fileID {
		rotated = true
	} else if head != "" && t.headDigest != "" && head != t.headDigest {
		rotated = true
	} else if info.Size() < t.offset {
		rotated = true
	}
	if rotated {
		t.offset = 0
		t.partial = ""
	}
	t.fileID = id
	t.headDigest = head

	if _, err := f.Seek(t.offset, io.SeekStart); err != nil {
		return nil, err
	}

	r := bufio.NewReaderSize(f, 32*1024)
	var lines []string
	var readBytes int64
	for {
		chunk, err := r.ReadString('\n')
		readBytes += int64(len(chunk))
		if len(chunk) > 0 {
			if strings.HasSuffix(chunk, "\n") {
				full := t.partial + strings.TrimRight(chunk, "\r\n")
				t.partial = ""
				if len(full) > t.maxLineBytes {
					full = full[:t.maxLineBytes]
				}
				if full != "" {
					lines = append(lines, full)
				}
			} else {
				t.partial += chunk
				if len(t.partial) > t.maxLineBytes {
					t.partial = t.partial[:t.maxLineBytes]
				}
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return lines, err
		}
	}
	t.offset += readBytes
	return lines, nil
}
