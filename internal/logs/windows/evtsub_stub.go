//go:build !windows

package winlogs

import (
	"context"
	"errors"
	"time"

	"github.com/openserverfirewall/osfw/pkg/protocol"
)

const (
	DefaultSecurityXPath = `*[System[(EventID=4625 or EventID=4740 or EventID=4771)]]`
	DefaultRDPXPath      = `*[System[(EventID=1149)]]`
)

// QueryRecentEvents is only supported natively on Windows via `wevtapi.dll`.
func QueryRecentEvents(context.Context, string, string, int, time.Time) ([]protocol.SecurityEvent, error) {
	return nil, errors.New("Windows wevtapi.dll Event Log reader is only available on Windows")
}
