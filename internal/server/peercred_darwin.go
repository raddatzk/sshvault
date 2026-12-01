package server

import (
	"net"

	"golang.org/x/sys/unix"

	"sshvault/internal/agent"
)

// PeerCredentials reads the UID (LOCAL_PEERCRED, which getpeereid uses internally on macOS)
// and PID (LOCAL_PEERPID) of the connected process from the kernel.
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
