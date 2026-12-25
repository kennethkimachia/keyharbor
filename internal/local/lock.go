package local

import (
	"errors"
	"os"
	"path/filepath"
)

// ErrLocked means another KeyHarbor process is using the vault.
var ErrLocked = errors.New("another KeyHarbor command is running. Try again when it has finished")

// Lock stops two KeyHarbor processes from changing local files at once. The
// system releases it if the process dies. Call the returned function to
// release it sooner.
func (h Home) Lock() (release func(), err error) {
	if !h.Exists() {
		return nil, ErrNotSetUp
	}
	f, err := os.OpenFile(filepath.Join(h.dir, "lock"), os.O_CREATE|os.O_RDWR, privateFile)
	if err != nil {
		return nil, err
	}
	if err := lockFile(f); err != nil {
		_ = f.Close()
		return nil, ErrLocked
	}
	return func() {
		// Closing is not enough: a process that is just being started briefly
		// holds a copy of the open file, and that copy would keep the lock.
		_ = unlockFile(f)
		_ = f.Close()
	}, nil
}
