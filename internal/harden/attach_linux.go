package harden

import "golang.org/x/sys/unix"

func blockAttach() { _ = unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0) }
