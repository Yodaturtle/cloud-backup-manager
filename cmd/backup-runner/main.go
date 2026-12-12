// Command backup-runner is the remote helper executed by the normal SSH
// user via a restricted NOPASSWD sudo rule. See internal/remote.
package main

import (
	"os"

	"cloudbackupmanager/internal/remote"
	"cloudbackupmanager/internal/version"
)

func main() {
	os.Exit(remote.RunnerMain(os.Args[1:], remote.Env{Geteuid: os.Geteuid, Stdout: os.Stdout,
		Version: version.Version, Protocol: version.RemoteProtocolVersion, CheckOwnership: true}))
}
