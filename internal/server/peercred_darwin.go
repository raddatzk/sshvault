package server

import (
	"net"
	"unsafe"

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
		cred  *unix.Xucred
		pid   int
		token []byte
		serr  error
	)
	err = raw.Control(func(fd uintptr) {
		cred, serr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		if serr == nil {
			pid, serr = unix.GetsockoptInt(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERPID)
		}
		if serr == nil {
			token, serr = peerToken(fd)
		}
	})
	if err == nil {
		err = serr
	}
	if err != nil {
		return agent.Peer{}, err
	}
	return agent.Peer{UID: int(cred.Uid), PID: pid, Token: token}, nil
}

// localPeerToken is LOCAL_PEERTOKEN from <sys/un.h>: the peer's audit token (32 bytes), taken
// when the connection was made. Unlike the PID it identifies the process image: it changes when
// the process execs another program.
const localPeerToken = 0x006

func peerToken(fd uintptr) ([]byte, error) {
	token := make([]byte, 32)
	size := uint32(len(token))
	_, _, errno := unix.Syscall6(unix.SYS_GETSOCKOPT, fd, unix.SOL_LOCAL, localPeerToken,
		uintptr(unsafe.Pointer(&token[0])), uintptr(unsafe.Pointer(&size)), 0)
	if errno != 0 {
		return nil, errno
	}
	return token[:size], nil
}
