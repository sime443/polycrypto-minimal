//go:build !linux

package main

// No verified queue inspection on this platform. Preserve ordinary shutdown.
func (c *countedConn) queuedBytes() int32 { return -1 }
