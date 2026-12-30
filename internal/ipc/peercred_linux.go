//go:build linux

package ipc

import (
	"fmt"
	"net"
	"syscall"
)

func getUnixPeerCred(conn *net.UnixConn) (uint32, uint32, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, 0, err
	}
	var cred *syscall.Ucred
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		cred, sockErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return 0, 0, err
	}
	if sockErr != nil {
		return 0, 0, fmt.Errorf("SO_PEERCRED failed: %w", sockErr)
	}
	return cred.Uid, cred.Gid, nil
}
