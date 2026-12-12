// Command backup-admin is the administrative remote helper; it is only
// executed within a privileged session. See internal/remote.
package main

import (
	"os"

	"cloudbackupmanager/internal/remote"
	"cloudbackupmanager/internal/version"
)

func main() {
	os.Exit(remote.AdminMain(os.Args[1:], remote.Env{Geteuid: os.Geteuid, Stdout: os.Stdout,
		Version: version.Version, Protocol: version.RemoteProtocolVersion, CheckOwnership: true}))
}
