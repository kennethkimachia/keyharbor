package prompt

import "golang.org/x/sys/unix"

// maxLine is where Linux starts dropping characters from a typed line.
const maxLine = 4095

func inputWaiting(fd int) bool {
	n, err := unix.IoctlGetInt(fd, unix.TIOCINQ)
	return err == nil && n > 0
}

func discardInput(fd int) { _ = unix.IoctlSetInt(fd, unix.TCFLSH, unix.TCIFLUSH) }
