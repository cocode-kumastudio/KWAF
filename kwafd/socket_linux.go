package main

import (
	"net"
	"os"
	"syscall"
)

type peerCredListener struct {
	net.Listener
	allowedUIDs []uint32
}

func (l *peerCredListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		uc, ok := conn.(*net.UnixConn)
		if !ok {
			_ = conn.Close()
			continue
		}
		raw, err := uc.SyscallConn()
		if err != nil {
			_ = conn.Close()
			continue
		}
		var uid uint32
		var credErr error
		if err := raw.Control(func(fd uintptr) {
			ucred, e := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
			if e != nil {
				credErr = e
				return
			}
			uid = ucred.Uid
		}); err != nil || credErr != nil {
			_ = conn.Close()
			continue
		}
		allowed := false
		for _, u := range l.allowedUIDs {
			if u == uid {
				allowed = true
				break
			}
		}
		if !allowed {
			_ = conn.Close()
			continue
		}
		return conn, nil
	}
}

func wrapAdminListener(ln net.Listener) net.Listener {
	uids := []uint32{uint32(os.Geteuid()), 0}
	return &peerCredListener{Listener: ln, allowedUIDs: uids}
}
