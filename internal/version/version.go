// Package version exposes build and compatibility metadata of the application.
package version

// These values are overridden at build time via -ldflags.
var (
	Version   = "0.25.0"
	Commit    = "unknown"
	BuildDate = "unknown"
)

const (
	// RepositoryFormatVersion is written into every restore point.
	RepositoryFormatVersion = 1
	// RemoteProtocolVersion is spoken by this build's remote helper.
	// Protocol 5 pins the transport recipient inside the job definition;
	// protocol 6 adds followed compose stacks (plan schema 5).
	RemoteProtocolVersion = 6
	// MinRemoteProtocolVersion is the oldest helper protocol the central
	// application still accepts; older helpers are reported as unsupported.
	// Helpers before protocol 5 encrypt to any recipient named on the
	// command line, so they must be updated before backups run again.
	MinRemoteProtocolVersion = 5
)
