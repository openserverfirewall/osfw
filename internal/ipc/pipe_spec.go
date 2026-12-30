package ipc

const (
	// AdminPipeName is the Windows Named Pipe path for privileged local IPC.
	AdminPipeName = `\\.\pipe\nlkfw-admin`
	// AdminPipeSDDL restricts Named Pipe access strictly to SYSTEM (SY) and BUILTIN\Administrators (BA).
	AdminPipeSDDL = "D:P(A;;GA;;;SY)(A;;GA;;;BA)"
)
