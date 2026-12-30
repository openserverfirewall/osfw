//go:build windows

package core

// WindowsServiceInfo documents SCM service metadata for Windows Server deployments.
// Full live svc.Handler registration plugs directly into Daemon.Start/Stop.
const WindowsServiceName = "nlkfw"
