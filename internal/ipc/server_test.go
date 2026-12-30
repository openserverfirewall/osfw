package ipc

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"strings"
	"testing"

	"github.com/openserverfirewall/osfw/pkg/protocol"
)

type stubHandler struct {
	banCalls int
}

func (s *stubHandler) Handle(_ context.Context, req Request) Response {
	if req.Op == "apply_ban" {
		s.banCalls++
	}
	return Response{ID: req.ID, OK: true, Data: map[string]any{"op": req.Op}}
}

func TestIsAuthorizedPeer(t *testing.T) {
	if !IsAuthorizedPeer(0, 0, []uint32{0}, []uint32{999}) {
		t.Fatalf("root UID 0 must be authorized")
	}
	if !IsAuthorizedPeer(998, 999, []uint32{0}, []uint32{999}) {
		t.Fatalf("configured group GID 999 must be authorized")
	}
	if IsAuthorizedPeer(1001, 1001, []uint32{0}, []uint32{999}) {
		t.Fatalf("unprivileged web UID 1001 must be rejected")
	}
}

func TestIPCServerIdempotencyAndSizeLimit(t *testing.T) {
	h := &stubHandler{}
	srv := NewServer("", h, []uint32{0}, nil)

	c1, s1 := net.Pipe()
	defer c1.Close()
	go srv.ServeConn(context.Background(), s1)

	req := Request{
		ID:             "r1",
		Op:             "apply_ban",
		IdempotencyKey: "idem-1",
		Ban:            &protocol.BanRequest{Target: netip.MustParsePrefix("203.0.113.5/32")},
	}
	enc := json.NewEncoder(c1)
	dec := json.NewDecoder(c1)

	if err := enc.Encode(req); err != nil {
		t.Fatal(err)
	}
	var resp1 Response
	if err := dec.Decode(&resp1); err != nil || !resp1.OK {
		t.Fatalf("expected OK resp1, got (%+v, %v)", resp1, err)
	}

	// Duplicate idempotency key must NOT invoke handler a second time.
	req.ID = "r2"
	if err := enc.Encode(req); err != nil {
		t.Fatal(err)
	}
	var resp2 Response
	if err := dec.Decode(&resp2); err != nil || !resp2.OK {
		t.Fatalf("expected cached OK resp2, got (%+v, %v)", resp2, err)
	}
	if h.banCalls != 1 {
		t.Fatalf("expected exactly 1 handler ban call due to idempotency, got %d", h.banCalls)
	}

	// Oversized line (> 1 MiB) must be rejected safely.
	c2, s2 := net.Pipe()
	defer c2.Close()
	go srv.ServeConn(context.Background(), s2)
	big := `{"id":"big","op":"status","target":"` + strings.Repeat("a", MaxFrameBytes+10) + `"}` + "\n"
	_, _ = c2.Write([]byte(big))
	var respBig Response
	if err := json.NewDecoder(c2).Decode(&respBig); err == nil && respBig.OK {
		t.Fatalf("expected oversized frame rejection")
	}
}
