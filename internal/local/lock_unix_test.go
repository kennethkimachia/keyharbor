//go:build unix

package local

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// A process being started holds copies of every open file until it runs its
// own program. Such a copy must not keep the lock after it was released.
func TestLockIsReleasedDespiteACopy(t *testing.T) {
	h, _ := setUp(t)
	release, err := h.Lock()
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(copyOf(t, filepath.Join(h.dir, "lock")))
	release()
	release, err = h.Lock()
	if err != nil {
		t.Fatalf("after release: %v", err)
	}
	release()
}

// copyOf duplicates this process's open descriptor of the file at path.
func copyOf(t *testing.T, path string) int {
	t.Helper()
	var want, got unix.Stat_t
	if err := unix.Stat(path, &want); err != nil {
		t.Fatal(err)
	}
	for fd := range 1024 {
		if unix.Fstat(fd, &got) != nil || got.Dev != want.Dev || got.Ino != want.Ino {
			continue
		}
		dup, err := unix.Dup(fd)
		if err != nil {
			t.Fatal(os.NewSyscallError("dup", err))
		}
		return dup
	}
	t.Fatal("the lock file is not open")
	return -1
}
