package main

import (
	"net"
	"syscall"
	"unsafe"
)

// HTTP/2 can report idle while the kernel still has response bytes pending.
// Linux TIOCOUTQ (SIOCOUTQ) includes both unsent and unacknowledged TCP data.
// Any ambiguity leaves the normal shutdown in charge.
func (c *countedConn) queuedBytes() int32 {
	tcp, ok := c.Conn.(*net.TCPConn)
	if !ok {
		return -1
	}
	raw, err := tcp.SyscallConn()
	if err != nil {
		return -1
	}
	var pending int32 = -1
	err = raw.Control(func(fd uintptr) {
		_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, syscall.TIOCOUTQ, uintptr(unsafe.Pointer(&pending)))
		if errno != 0 {
			pending = -1
		}
	})
	if err != nil {
		return -1
	}
	return pending
}
