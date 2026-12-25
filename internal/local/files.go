// Package local manages the files KeyHarbor keeps on this device: the
// encrypted key file, the pinned state, a lock and the vault clone.
package local

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
)

const (
	privateFile = 0o600
	privateDir  = 0o700
)

// ErrPermissions means other users could read or change a private file.
var ErrPermissions = errors.New("the file is open to other users of this computer")

// WriteFile writes a private file atomically: readers see the old content or
// the new, never a mix. The file is only readable by the current user.
func WriteFile(path string, data []byte) (err error) {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".keyharbor-*") // Created with mode 0600.
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
		}
	}()
	if runtime.GOOS != "windows" {
		if err = tmp.Chmod(privateFile); err != nil {
			return err
		}
	}
	if _, err = tmp.Write(data); err != nil {
		return err
	}
	if err = tmp.Sync(); err != nil {
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	syncDir(dir)
	return nil
}

// CreateFile writes a new private file and fails if the path exists. It uses no
// temporary file, so an interruption cannot leave a copy under another name,
// which matters when only the final name is ignored by Git.
func CreateFile(path string, data []byte) (err error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, privateFile)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = f.Close()
			_ = os.Remove(path)
		}
	}()
	if _, err = f.Write(data); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	return f.Close()
}

// syncDir makes a rename survive a power cut. Not every system supports it, so
// failure is not an error.
func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
}

// CheckPrivate reports whether path is a regular file or directory that only
// the current user can access. Windows has no equivalent mode bits, so there
// it only checks the file type.
func CheckPrivate(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() && !info.IsDir() {
		return fmt.Errorf("%s is not a regular file", path)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		want := fs.FileMode(privateFile)
		if info.IsDir() {
			want = privateDir
		}
		return fmt.Errorf("%w: %s. Fix it with: chmod %o %q", ErrPermissions, path, want, path)
	}
	return nil
}

func readPrivate(path string) ([]byte, error) {
	if err := CheckPrivate(path); err != nil {
		return nil, err
	}
	return os.ReadFile(path)
}

// GitWorkTree returns the root of the Git repository that contains path, or ""
// if there is none. The path itself need not exist.
func GitWorkTree(path string) string {
	path, err := filepath.Abs(path)
	if err != nil {
		return ""
	}
	if real, err := filepath.EvalSymlinks(path); err == nil {
		path = real
	} else if real, err := filepath.EvalSymlinks(filepath.Dir(path)); err == nil {
		path = filepath.Join(real, filepath.Base(path))
	}
	for dir := path; ; dir = filepath.Dir(dir) {
		if _, err := os.Lstat(filepath.Join(dir, ".git")); err == nil {
			return dir
		}
		if dir == filepath.Dir(dir) {
			return ""
		}
	}
}
