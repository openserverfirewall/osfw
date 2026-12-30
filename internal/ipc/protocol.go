package ipc

import (
	"context"

	"github.com/openserverfirewall/osfw/pkg/protocol"
)

const MaxFrameBytes = 1024 * 1024 // 1 MiB

// Request is a single framed local IPC command from panel plugins, EmailYZ, or nlkAi.
type Request struct {
	ID             string                  `json:"id"`
	Op             string                  `json:"op"` // submit_event | apply_ban | remove_ban | status | confirm_policy
	Event          *protocol.SecurityEvent `json:"event,omitempty"`
	Ban            *protocol.BanRequest    `json:"ban,omitempty"`
	Target         string                  `json:"target,omitempty"`
	IdempotencyKey string                  `json:"idempotency_key,omitempty"`
}

// Response is returned for every framed Request.
type Response struct {
	ID    string `json:"id"`
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
	Data  any    `json:"data,omitempty"`
}

// Handler executes authorized IPC requests.
type Handler interface {
	Handle(ctx context.Context, req Request) Response
}

// IsAuthorizedPeer checks kernel-verified peer UID/GID against allowlists.
func IsAuthorizedPeer(uid, gid uint32, allowedUIDs, allowedGIDs []uint32) bool {
	for _, u := range allowedUIDs {
		if uid == u {
			return true
		}
	}
	for _, g := range allowedGIDs {
		if gid == g {
			return true
		}
	}
	return false
}
