package ipc

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Server serves framed JSONL IPC requests with peer-credential checks and bounded idempotency cache.
type Server struct {
	addr        string
	handler     Handler
	allowedUIDs []uint32
	allowedGIDs []uint32

	mu       sync.Mutex
	idemKeys map[string]Response
	idemList []string
}

func NewServer(addr string, handler Handler, allowedUIDs, allowedGIDs []uint32) *Server {
	return &Server{
		addr:        addr,
		handler:     handler,
		allowedUIDs: allowedUIDs,
		allowedGIDs: allowedGIDs,
		idemKeys:    make(map[string]Response),
	}
}

func (s *Server) cacheResponse(key string, resp Response) {
	if key == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.idemKeys[key]; exists {
		return
	}
	if len(s.idemList) >= 1024 {
		oldest := s.idemList[0]
		s.idemList = s.idemList[1:]
		delete(s.idemKeys, oldest)
	}
	s.idemKeys[key] = resp
	s.idemList = append(s.idemList, key)
}

func (s *Server) lookupIdem(key string) (Response, bool) {
	if key == "" {
		return Response{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.idemKeys[key]
	return r, ok
}

// ListenAndServeUnix binds a 0660 Unix domain socket (Linux/Unix) and serves until ctx is cancelled.
func (s *Server) ListenAndServeUnix(ctx context.Context) error {
	if err := os.MkdirAll(filepath.Dir(s.addr), 0o750); err != nil {
		return err
	}
	if fi, err := os.Lstat(s.addr); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing symlink at IPC socket path %q", s.addr)
		}
		_ = os.Remove(s.addr)
	}
	ln, err := net.Listen("unix", s.addr)
	if err != nil {
		return err
	}
	if err := os.Chmod(s.addr, 0o660); err != nil {
		_ = ln.Close()
		return err
	}
	defer os.Remove(s.addr)
	sem := make(chan struct{}, 64)
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		select {
		case sem <- struct{}{}:
			go func() {
				defer func() { <-sem }()
				s.ServeConn(ctx, conn)
			}()
		default:
			_ = conn.Close()
		}
	}
}

// ServeConn handles framed JSONL requests on an established net.Conn.
func (s *Server) ServeConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()

	if uc, ok := conn.(*net.UnixConn); ok {
		uid, gid, err := getUnixPeerCred(uc)
		if err != nil || !IsAuthorizedPeer(uid, gid, s.allowedUIDs, s.allowedGIDs) {
			_ = json.NewEncoder(conn).Encode(Response{OK: false, Error: "unauthorized peer"})
			return
		}
	}

	r := bufio.NewReaderSize(conn, 16*1024)
	enc := json.NewEncoder(conn)
	for {
		_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
		line, isPrefix, err := readBoundedLine(r, MaxFrameBytes)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return
			}
			_ = enc.Encode(Response{OK: false, Error: err.Error()})
			return
		}
		if isPrefix {
			_ = enc.Encode(Response{OK: false, Error: fmt.Sprintf("frame exceeds %d bytes", MaxFrameBytes)})
			return
		}
		if len(line) == 0 {
			continue
		}
		var req Request
		if err := json.Unmarshal(line, &req); err != nil {
			_ = enc.Encode(Response{OK: false, Error: "invalid JSON request"})
			continue
		}
		if cached, ok := s.lookupIdem(req.IdempotencyKey); ok {
			cached.ID = req.ID
			if err := enc.Encode(cached); err != nil {
				return
			}
			continue
		}
		resp := s.handler.Handle(ctx, req)
		resp.ID = req.ID
		if resp.OK && req.IdempotencyKey != "" {
			s.cacheResponse(req.IdempotencyKey, resp)
		}
		if err := enc.Encode(resp); err != nil {
			return
		}
	}
}

func readBoundedLine(r *bufio.Reader, limit int) ([]byte, bool, error) {
	var buf []byte
	for {
		frag, err := r.ReadSlice('\n')
		buf = append(buf, frag...)
		if len(buf) > limit {
			return nil, true, nil
		}
		if err == nil {
			// trim CR/LF
			for len(buf) > 0 && (buf[len(buf)-1] == '\n' || buf[len(buf)-1] == '\r') {
				buf = buf[:len(buf)-1]
			}
			return buf, false, nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(err, io.EOF) {
			if len(buf) == 0 {
				return nil, false, io.EOF
			}
			return buf, false, nil
		}
		return nil, false, err
	}
}
