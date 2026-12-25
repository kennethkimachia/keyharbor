//go:build unix

package harden

import "golang.org/x/sys/unix"

func process() func() {
	blockAttach()
	var before unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_CORE, &before); err != nil {
		return func() {}
	}
	// Only the soft limit changes, so it can be raised again.
	off := before
	off.Cur = 0
	_ = unix.Setrlimit(unix.RLIMIT_CORE, &off)
	return func() { _ = unix.Setrlimit(unix.RLIMIT_CORE, &before) }
}
