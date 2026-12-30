//go:build windows

package winlogs

import (
	"context"
	"fmt"
	"syscall"
	"time"
	"unsafe"

	"github.com/openserverfirewall/osfw/pkg/protocol"
)

const (
	evtQueryChannelPath  = 0x1
	evtQueryReverseDir   = 0x200
	evtRenderEventXml    = 1
	errInsufficientBuff  = syscall.Errno(122)
	errNoMoreItems       = syscall.Errno(259)
)

var (
	modWevtapi   = syscall.NewLazyDLL("wevtapi.dll")
	procEvtQuery = modWevtapi.NewProc("EvtQuery")
	procEvtNext  = modWevtapi.NewProc("EvtNext")
	procEvtRend  = modWevtapi.NewProc("EvtRender")
	procEvtClose = modWevtapi.NewProc("EvtClose")
)

// QueryRecentEvents queries a Windows Event Log channel via native `wevtapi.dll` (no subprocess)
// using an XPath query and parses matching entries via ParseEventXML.
func QueryRecentEvents(ctx context.Context, channel, xpathQuery string, maxEvents int, now time.Time) ([]protocol.SecurityEvent, error) {
	if maxEvents <= 0 {
		maxEvents = 100
	}
	if maxEvents > 500 {
		maxEvents = 500
	}
	chPtr, err := syscall.UTF16PtrFromString(channel)
	if err != nil {
		return nil, err
	}
	qPtr, err := syscall.UTF16PtrFromString(xpathQuery)
	if err != nil {
		return nil, err
	}
	r1, _, callErr := procEvtQuery.Call(
		0,
		uintptr(unsafe.Pointer(chPtr)),
		uintptr(unsafe.Pointer(qPtr)),
		evtQueryChannelPath|evtQueryReverseDir,
	)
	if r1 == 0 {
		return nil, fmt.Errorf("EvtQuery(%s) failed: %w", channel, callErr)
	}
	queryHandle := r1
	defer procEvtClose.Call(queryHandle)

	handles := make([]uintptr, 32)
	var out []protocol.SecurityEvent
	for len(out) < maxEvents {
		select {
		case <-ctx.Done():
			return out, ctx.Err()
		default:
		}
		var returned uint32
		ok, _, nextErr := procEvtNext.Call(
			queryHandle,
			uintptr(len(handles)),
			uintptr(unsafe.Pointer(&handles[0])),
			1000, // 1s timeout
			0,
			uintptr(unsafe.Pointer(&returned)),
		)
		if ok == 0 {
			if nextErr == errNoMoreItems {
				break
			}
			return out, fmt.Errorf("EvtNext failed: %w", nextErr)
		}
		if returned == 0 {
			break
		}
		for i := uint32(0); i < returned; i++ {
			h := handles[i]
			if rawXML, rerr := renderEventXML(h); rerr == nil {
				if ev, matched := ParseEventXML(rawXML, now); matched {
					out = append(out, ev)
				}
			}
			procEvtClose.Call(h)
			if len(out) >= maxEvents {
				break
			}
		}
	}
	return out, nil
}

func renderEventXML(evtHandle uintptr) ([]byte, error) {
	var used uint32
	var propCount uint32
	// First probe required buffer size (in bytes).
	_, _, err := procEvtRend.Call(
		0,
		evtHandle,
		evtRenderEventXml,
		0,
		0,
		uintptr(unsafe.Pointer(&used)),
		uintptr(unsafe.Pointer(&propCount)),
	)
	if err != errInsufficientBuff || used == 0 || used > 256*1024 {
		return nil, fmt.Errorf("EvtRender size probe failed: %w", err)
	}
	buf := make([]uint16, (used+1)/2)
	ok, _, rerr := procEvtRend.Call(
		0,
		evtHandle,
		evtRenderEventXml,
		uintptr(len(buf)*2),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&used)),
		uintptr(unsafe.Pointer(&propCount)),
	)
	if ok == 0 {
		return nil, fmt.Errorf("EvtRender failed: %w", rerr)
	}
	return []byte(syscall.UTF16ToString(buf)), nil
}

// DefaultSecurityXPath selects Security logon/lockout/Kerberos failure events (4625, 4740, 4771).
const DefaultSecurityXPath = `*[System[(EventID=4625 or EventID=4740 or EventID=4771)]]`

// DefaultRDPXPath selects TerminalServices-RemoteConnectionManager/Operational event 1149.
const DefaultRDPXPath = `*[System[(EventID=1149)]]`
