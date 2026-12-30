//go:build !linux

package logs

import "os"

func fileIdentity(os.FileInfo) string { return "" }
