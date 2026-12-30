//go:build !windows

package ipc

import (
	"context"
	"errors"
)

// ListenAndServePipe is only available on Windows.
func (s *Server) ListenAndServePipe(context.Context, string) error {
	return errors.New("Windows Named Pipe IPC server is only available on Windows")
}
