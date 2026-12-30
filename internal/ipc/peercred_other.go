//go:build !linux

package ipc

import (
	"errors"
	"net"
)

func getUnixPeerCred(*net.UnixConn) (uint32, uint32, error) {
	return 0, 0, errors.New("SO_PEERCRED is only supported on Linux")
}
