package harden

import (
	"testing"

	"golang.org/x/sys/unix"
)

func TestProcessDisablesDumpsAndRestoresTheLimit(t *testing.T) {
	var before, during, after unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_CORE, &before); err != nil {
		t.Fatal(err)
	}
	restore := Process()
	_ = unix.Getrlimit(unix.RLIMIT_CORE, &during)
	restore()
	_ = unix.Getrlimit(unix.RLIMIT_CORE, &after)

	if during.Cur != 0 || after != before {
		t.Errorf("core limit went %v, %v, %v", before, during, after)
	}
	if dumpable, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0); err != nil || dumpable != 0 {
		t.Errorf("dumpable = %d, %v", dumpable, err)
	}
	_ = unix.Prctl(unix.PR_SET_DUMPABLE, 1, 0, 0, 0)
}
