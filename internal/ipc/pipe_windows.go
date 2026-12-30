//go:build windows

package ipc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"syscall"
	"unsafe"
)

const (
	pipeAccessDuplex       = 0x00000003
	pipeTypeMessage        = 0x00000004
	pipeReadModeMessage    = 0x00000002
	pipeWait               = 0x00000000
	pipeRejectRemoteClient = 0x00000008
	pipeMaxInstances       = 64
	pipeBufferSize         = 64 * 1024
	errPipeConnected       = syscall.Errno(535)
)

var (
	modKernel32                 = syscall.NewLazyDLL("kernel32.dll")
	modAdvapi32                 = syscall.NewLazyDLL("advapi32.dll")
	procCreateNamedPipeW        = modKernel32.NewProc("CreateNamedPipeW")
	procConnectNamedPipe        = modKernel32.NewProc("ConnectNamedPipe")
	procDisconnectNamedPipe     = modKernel32.NewProc("DisconnectNamedPipe")
	procConvertStringSDToSDW    = modAdvapi32.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
	procLocalFree               = modKernel32.NewProc("LocalFree")
)

type securityAttributes struct {
	nLength              uint32
	lpSecurityDescriptor uintptr
	bInheritHandle       int32
}

// ListenAndServePipe runs a SDDL-restricted Windows Named Pipe IPC server accepting connections
// strictly from SYSTEM and BUILTIN\Administrators (AdminPipeSDDL), rejecting remote clients.
func (s *Server) ListenAndServePipe(ctx context.Context, pipeName string) error {
	if pipeName == "" {
		pipeName = AdminPipeName
	}
	namePtr, err := syscall.UTF16PtrFromString(pipeName)
	if err != nil {
		return err
	}
	sddlPtr, err := syscall.UTF16PtrFromString(AdminPipeSDDL)
	if err != nil {
		return err
	}
	var sd uintptr
	ok, _, sdErr := procConvertStringSDToSDW.Call(
		uintptr(unsafe.Pointer(sddlPtr)),
		1, // SDDL_REVISION_1
		uintptr(unsafe.Pointer(&sd)),
		0,
	)
	if ok == 0 || sd == 0 {
		return fmt.Errorf("ConvertStringSecurityDescriptorToSecurityDescriptorW failed: %w", sdErr)
	}
	defer procLocalFree.Call(sd)

	sa := securityAttributes{
		nLength:              uint32(unsafe.Sizeof(securityAttributes{})),
		lpSecurityDescriptor: sd,
		bInheritHandle:       0,
	}

	for {
		select {
		case <-ctx.Done():
			return nil
		default:
		}
		h, _, cErr := procCreateNamedPipeW.Call(
			uintptr(unsafe.Pointer(namePtr)),
			pipeAccessDuplex,
			pipeTypeMessage|pipeReadModeMessage|pipeWait|pipeRejectRemoteClient,
			pipeMaxInstances,
			pipeBufferSize,
			pipeBufferSize,
			0,
			uintptr(unsafe.Pointer(&sa)),
		)
		pipeHandle := syscall.Handle(h)
		if pipeHandle == syscall.InvalidHandle {
			return fmt.Errorf("CreateNamedPipeW(%s) failed: %w", pipeName, cErr)
		}
		r1, _, connErr := procConnectNamedPipe.Call(uintptr(pipeHandle), 0)
		if r1 == 0 && connErr != errPipeConnected {
			_ = syscall.CloseHandle(pipeHandle)
			if errors.Is(ctx.Err(), context.Canceled) {
				return nil
			}
			continue
		}
		go s.servePipeHandle(ctx, pipeHandle)
	}
}

func (s *Server) servePipeHandle(ctx context.Context, h syscall.Handle) {
	defer func() {
		procDisconnectNamedPipe.Call(uintptr(h))
		_ = syscall.CloseHandle(h)
	}()
	buf := make([]byte, pipeBufferSize)
	var n uint32
	if err := syscall.ReadFile(h, buf, &n, nil); err != nil || n == 0 {
		return
	}
	var req Request
	if err := json.Unmarshal(bytes.TrimSpace(buf[:n]), &req); err != nil {
		resp, _ := json.Marshal(Response{OK: false, Error: "invalid JSON request"})
		var written uint32
		_ = syscall.WriteFile(h, resp, &written, nil)
		return
	}
	resp := s.dispatch(ctx, req)
	out, err := json.Marshal(resp)
	if err != nil {
		return
	}
	var written uint32
	_ = syscall.WriteFile(h, out, &written, nil)
}

func (s *Server) dispatch(ctx context.Context, req Request) Response {
	if s.handler == nil {
		return Response{ID: req.ID, OK: false, Error: "handler unavailable"}
	}
	return s.handler.Handle(ctx, req)
}
