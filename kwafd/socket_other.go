//go:build !linux

package main

import "net"

func wrapAdminListener(ln net.Listener) net.Listener {
	return ln
}
