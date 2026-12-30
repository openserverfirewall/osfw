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
	headLen      int
	partial      string
	droppingLine bool
}

func NewTailer(path string, maxLineBytes int) *Tailer {
	if maxLineBytes <= 0 {
		maxLineBytes = 65536
	}
	return &Tailer{path: path, maxLineBytes: maxLineBytes}
}

func readHeadDigest(f *os.File, n int) (string, int) {
	if n <= 0 || n > fingerprintLen {
		n = fingerprintLen
	}
	buf := make([]byte, n)
	got, _ := f.ReadAt(buf, 0)
	if got == 0 {
		return "", 0
	}
	sum := sha256.Sum256(buf[:got])
	return hex.EncodeToString(sum[:8]), got
}

// SeekToEnd positions the tailer at the current end of the file so live daemons
// do not replay historical log storms on startup.
func (t *Tailer) SeekToEnd() {
	f, err := os.Open(t.path)
	if err != nil {
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return
	}
	t.offset = info.Size()
	t.fileID = fileIdentity(info)
	t.headDigest, t.headLen = readHeadDigest(f, fingerprintLen)
}

// Poll returns newly appended complete lines since the previous call.
// Missing files return (nil, nil) without error.
func (t *Tailer) Poll() ([]string, error) {
	f, err := os.Open(t.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			t.offset = 0
			t.fileID = ""
			t.headDigest = ""
			t.headLen = 0
			t.partial = ""
			t.droppingLine = false
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, err
	}

	id := fileIdentity(info)
	rotated := false
	if id != "" && t.fileID != "" && id != t.fileID {
		rotated = true
	} else if info.Size() < t.offset {
		rotated = true
	} else if t.headDigest != "" && t.headLen > 0 {
		// Compare strictly over previously hashed prefix length so small growing files don't falsely rotate.
		curDigest, curLen := readHeadDigest(f, t.headLen)
		if curLen < t.headLen || curDigest != t.headDigest {
			rotated = true
		}
	}
	if rotated {
		t.offset = 0
		t.partial = ""
		t.droppingLine = false
		t.headDigest = ""
		t.headLen = 0
	}
	t.fileID = id
	if t.headDigest == "" {
		t.headDigest, t.headLen = readHeadDigest(f, fingerprintLen)
	}

	if _, err := f.Seek(t.offset, io.SeekStart); err != nil {
		return nil, err
	}

	r := bufio.NewReaderSize(f, 32*1024)
	var lines []string
	var readBytes int64
	for {
		frag, err := r.ReadSlice('\n')
		readBytes += int64(len(frag))
		if len(frag) > 0 && !t.droppingLine {
			rem := t.maxLineBytes - len(t.partial)
			if rem > 0 {
				if len(frag) > rem {
					t.partial += string(frag[:rem])
					t.droppingLine = true
				} else {
					t.partial += string(frag)
				}
			} else {
				t.droppingLine = true
			}
		}
		if err == nil {
			full := strings.TrimRight(t.partial, "\r\n")
			t.partial = ""
			t.droppingLine = false
			if len(full) > t.maxLineBytes {
				full = full[:t.maxLineBytes]
			}
			if full != "" {
				lines = append(lines, full)
			}
			continue
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(err, io.EOF) {
			break
		}
		t.offset += readBytes
		return lines, err
	}
	t.offset += readBytes
	return lines, nil
}
