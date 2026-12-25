package local

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/kennethkimachia/keyharbor/internal/crypt"
	"github.com/kennethkimachia/keyharbor/internal/trust"
)

func newHome(t *testing.T) Home {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "config", "keyharbor")
	h, err := Locate(func(string) string { return dir })
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func setUp(t *testing.T) (Home, *State) {
	t.Helper()
	h := newHome(t)
	staged, err := h.Stage()
	if err != nil {
		t.Fatal(err)
	}
	s := &State{VaultID: "v", Remote: "r", Revision: 3}
	for _, role := range []trust.Role{trust.Device, trust.Recovery} {
		id, err := crypt.GenerateIdentity()
		if err != nil {
			t.Fatal(err)
		}
		s.Trusted = append(s.Trusted, trust.Key{Role: role, Name: string(role), Recipient: id.Recipient().String()})
	}
	if err := staged.SaveState(s); err != nil {
		t.Fatal(err)
	}
	if err := WriteFile(staged.IdentityFile(), []byte("FAKE")); err != nil {
		t.Fatal(err)
	}
	if err := h.Commit(staged); err != nil {
		t.Fatal(err)
	}
	return h, s
}

func mode(t *testing.T, path string) os.FileMode {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info.Mode().Perm()
}

func TestFilesArePrivate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no mode bits")
	}
	h, _ := setUp(t)
	if m := mode(t, h.Dir()); m != 0o700 {
		t.Errorf("directory mode is %o", m)
	}
	for _, path := range []string{h.StateFile(), h.IdentityFile()} {
		if m := mode(t, path); m != 0o600 {
			t.Errorf("%s mode is %o", filepath.Base(path), m)
		}
	}
}

func TestLoosePermissionsAreRefused(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no mode bits")
	}
	h, _ := setUp(t)
	for _, bad := range []os.FileMode{0o644, 0o640, 0o602} {
		for _, path := range []string{h.StateFile(), h.IdentityFile()} {
			if err := os.Chmod(path, bad); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := h.LoadState(); !errors.Is(err, ErrPermissions) {
			t.Errorf("state with mode %o: got %v", bad, err)
		}
		if _, err := h.LoadIdentity(); !errors.Is(err, ErrPermissions) {
			t.Errorf("identity with mode %o: got %v", bad, err)
		}
	}
}

func TestSymlinksAreRefused(t *testing.T) {
	h, _ := setUp(t)
	target := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.Rename(h.IdentityFile(), target); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, h.IdentityFile()); err != nil {
		t.Skip("symlinks are not available")
	}
	if _, err := h.LoadIdentity(); err == nil {
		t.Error("a symlinked key file was accepted")
	}
}

func TestWriteFileReplacesAndCleansUp(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "f")
	if err := os.WriteFile(path, []byte("old and much longer"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := WriteFile(path, []byte("new")); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(path); string(got) != "new" {
		t.Errorf("content is %q", got)
	}
	if m := mode(t, path); runtime.GOOS != "windows" && m != 0o600 {
		t.Errorf("mode after replacing a public file is %o", m)
	}

	// A failed write must leave no temporary file behind.
	blocked := filepath.Join(dir, "blocked")
	if err := os.MkdirAll(filepath.Join(blocked, "child"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := WriteFile(blocked, []byte("x")); err == nil {
		t.Error("writing over a directory should fail")
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 2 {
		t.Errorf("found %d entries, want 2", len(entries))
	}
}

func TestStateRoundTripAndTampering(t *testing.T) {
	h, want := setUp(t)
	got, err := h.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	if got.Revision != want.Revision || !trust.Compare(want.Trusted, got.Trusted).Empty() {
		t.Error("the state changed on the way through")
	}
	if err := WriteFile(h.StateFile(), []byte(`{"schema":1,"trusted":[]}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := h.LoadState(); err == nil {
		t.Error("a state with no trusted keys was accepted")
	}
}

func TestSetupNeverOverwrites(t *testing.T) {
	h, _ := setUp(t)
	if _, err := h.Stage(); !errors.Is(err, ErrAlreadySetUp) {
		t.Errorf("Stage: %v", err)
	}
	if err := h.Commit(Home{t.TempDir()}); !errors.Is(err, ErrAlreadySetUp) {
		t.Errorf("Commit: %v", err)
	}
	if _, err := newHome(t).LoadState(); !errors.Is(err, ErrNotSetUp) {
		t.Errorf("LoadState on a new device: %v", err)
	}
}

func TestHomeInsideARepositoryIsRefused(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	h, err := Locate(func(string) string { return filepath.Join(root, "a", "b") })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.Stage(); err == nil || !strings.Contains(err.Error(), "inside the Git repository") {
		t.Errorf("got %v", err)
	}
	if _, err := Locate(func(string) string { return "relative" }); err == nil {
		t.Error("a relative path was accepted")
	}
}

func TestLock(t *testing.T) {
	h, _ := setUp(t)
	release, err := h.Lock()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.Lock(); !errors.Is(err, ErrLocked) {
		t.Errorf("second lock: %v", err)
	}
	release()
	release, err = h.Lock()
	if err != nil {
		t.Fatalf("after release: %v", err)
	}
	release()
}
