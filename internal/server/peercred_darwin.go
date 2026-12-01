package server

import (
	"net"

	"golang.org/x/sys/unix"

	"sshvault/internal/agent"
)

// PeerCredentials liest UID (LOCAL_PEERCRED, was getpeereid auf macOS intern nutzt)
// und PID (LOCAL_PEERPID) des verbundenen Prozesses vom Kernel.
func PeerCredentials(c *net.UnixConn) (agent.Peer, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return agent.Peer{}, err
	}
	var (
		cred *unix.Xucred
		pid  int
		serr error
	)
	err = raw.Control(func(fd uintptr) {
		cred, serr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		if serr == nil {
			pid, serr = unix.GetsockoptInt(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERPID)
		}
	})
	if err == nil {
		err = serr
	}
	if err != nil {
		return agent.Peer{}, err
	}
	return agent.Peer{UID: int(cred.Uid), PID: pid}, nil
}
