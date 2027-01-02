// Package helper is the privileged Network Protection service of macOS and
// its command line recovery.
//
// The service runs as its own LaunchDaemon (io.github.yuhaiin.protection),
// independent of the Yuhaiin core. It owns the kill switch's PF anchor, the
// managed pf.conf lines, its PF enable reference and the saved protection
// state; the core only asks it for status and sends policy updates over a
// local socket. Because the rules live in the kernel and the service restores
// them at boot, protection holds while the core is stopped, crashed or
// killed.
package helper

import "github.com/Asutorufa/yuhaiin/pkg/sysnet/protection/pf"

// Fixed locations. The service accepts no paths from clients.
const (
	Label     = "io.github.yuhaiin.protection"
	PlistPath = "/Library/LaunchDaemons/" + Label + ".plist"
	StateDir  = pf.BackupDir
	StateFile = StateDir + "/state.json"
	SocketDir = "/var/run/io.github.yuhaiin"
	Socket    = SocketDir + "/protection.sock"
	// GroupName is the group of the Yuhaiin process's sockets, which the
	// kill switch lets through to proxy servers and direct destinations.
	GroupName = "_yuhaiin"
	// Binary is the stable command line location the service runs from.
	Binary = "/usr/local/bin/yuhaiin"
)
