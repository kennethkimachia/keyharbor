package gitx

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// TestMain keeps the developer's own Git configuration out of the tests.
func TestMain(m *testing.M) {
	os.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	os.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	os.Setenv("GIT_TERMINAL_PROMPT", "0")
	os.Exit(m.Run())
}

func newRemote(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "remote.git")
	if _, err := run(t.Context(), nil, "init", "--quiet", "--bare", "--initial-branch=main", "--", dir); err != nil {
		t.Fatal(err)
	}
	return dir
}

func newClone(t *testing.T, remote string) *Repo {
	t.Helper()
	r, err := Init(t.Context(), filepath.Join(t.TempDir(), "clone.git"), remote)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func commit(t *testing.T, r *Repo, base Tree, files map[string][]byte, parent string) string {
	t.Helper()
	id, err := r.Commit(t.Context(), base, files, parent, "")
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func push(t *testing.T, r *Repo, id string) {
	t.Helper()
	if err := r.Push(t.Context(), id); err != nil {
		t.Fatal(err)
	}
}

func TestCommitPushFetchRead(t *testing.T) {
	ctx, remote := t.Context(), newRemote(t)
	if n, err := Refs(ctx, remote); err != nil || n != 0 {
		t.Fatalf("new remote: %d refs, %v", n, err)
	}
	a, b := newClone(t, remote), newClone(t, remote)
	if _, err := b.Fetch(ctx); !errors.Is(err, ErrNoVault) {
		t.Fatalf("fetch from an empty remote: %v", err)
	}

	if info, err := os.Stat(a.dir); err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0o700) {
		t.Errorf("the clone's directory is not private: %v, %v", info.Mode(), err)
	}

	files := map[string][]byte{"one": []byte("1\n"), "dir/two": {0, 1, '\n', 2}, "dir/empty": {}}
	first := commit(t, a, nil, files, "")
	push(t, a, first)

	got, err := b.Fetch(ctx)
	if err != nil || got != first {
		t.Fatalf("Fetch = %s, %v; want %s", got, err, first)
	}
	tree, err := b.Tree(ctx, got)
	if err != nil {
		t.Fatal(err)
	}
	content, err := b.Read(ctx, tree, slices.Sorted(maps.Keys(tree)))
	if err != nil || !maps.EqualFunc(content, files, bytes.Equal) {
		t.Fatalf("Read = %q, %v", content, err)
	}

	second := commit(t, b, tree, map[string][]byte{"one": nil, "dir/two": []byte("new")}, first)
	push(t, b, second)
	tree, err = b.Tree(ctx, second)
	if paths := slices.Sorted(maps.Keys(tree)); err != nil || !slices.Equal(paths, []string{"dir/empty", "dir/two"}) {
		t.Errorf("after a delete the files are %q, %v", paths, err)
	}
	if ok, err := b.IsAncestor(ctx, first, second); !ok || err != nil {
		t.Errorf("IsAncestor = %v, %v", ok, err)
	}
	if ok, err := b.IsAncestor(ctx, second, first); ok || err != nil {
		t.Errorf("reversed IsAncestor = %v, %v", ok, err)
	}
}

func TestPushNeverOverwrites(t *testing.T) {
	ctx, remote := t.Context(), newRemote(t)
	a, b := newClone(t, remote), newClone(t, remote)
	base := commit(t, a, nil, map[string][]byte{"f": []byte("base")}, "")
	push(t, a, base)
	if _, err := b.Fetch(ctx); err != nil {
		t.Fatal(err)
	}

	theirs := commit(t, a, nil, map[string][]byte{"f": []byte("theirs")}, base)
	push(t, a, theirs)
	ours := commit(t, b, nil, map[string][]byte{"f": []byte("ours")}, base)
	if err := b.Push(ctx, ours); !errors.Is(err, ErrRejected) {
		t.Fatalf("a conflicting push gave %v, want ErrRejected", err)
	}
	if got, err := b.Fetch(ctx); err != nil || got != theirs {
		t.Errorf("the remote is at %s, %v; want %s", got, err, theirs)
	}
}

func TestPushToALostRemoteIsReported(t *testing.T) {
	remote := newRemote(t)
	r := newClone(t, remote)
	id := commit(t, r, nil, map[string][]byte{"f": []byte("x")}, "")
	if err := os.RemoveAll(remote); err != nil {
		t.Fatal(err)
	}
	if err := r.Push(t.Context(), id); !errors.Is(err, ErrUnconfirmed) {
		t.Errorf("got %v, want ErrUnconfirmed", err)
	}
}

func TestCommitsRevealNothing(t *testing.T) {
	t.Setenv("GIT_AUTHOR_NAME", "Real Name")
	t.Setenv("TZ", "Africa/Nairobi")
	r := newClone(t, newRemote(t))
	id := commit(t, r, nil, map[string][]byte{"f": []byte("x")}, "")
	out, err := r.git(t.Context(), nil, "cat-file", "commit", id)
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.SplitSeq(string(out), "\n") {
		if strings.HasPrefix(line, "author ") || strings.HasPrefix(line, "committer ") {
			if !strings.Contains(line, "KeyHarbor <keyharbor@localhost>") || !strings.HasSuffix(line, "+0000") {
				t.Errorf("unexpected identity: %q", line)
			}
		}
	}
	if !strings.HasSuffix(string(out), "\n\nUpdate vault\n") {
		t.Error("the commit message is not the fixed one")
	}
}

func TestHostileTreesAreRefused(t *testing.T) {
	ctx := t.Context()
	r := newClone(t, newRemote(t))
	blob, err := r.git(ctx, []byte("/etc/passwd"), "hash-object", "-w", "--stdin")
	if err != nil {
		t.Fatal(err)
	}
	id := strings.TrimSpace(string(blob))
	inner := commit(t, r, nil, map[string][]byte{"f": nil}, "")
	for name, entry := range map[string]string{
		"symlink":    "120000 blob " + id + "\tlink\x00",
		"executable": "100755 blob " + id + "\trun\x00",
		"submodule":  "160000 commit " + inner + "\tsub\x00",
	} {
		tree, err := r.git(ctx, []byte(entry), "mktree", "-z")
		if err != nil {
			t.Fatal(err)
		}
		c, err := r.git(ctx, nil, "commit-tree", "-m", "x", strings.TrimSpace(string(tree)))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := r.Tree(ctx, strings.TrimSpace(string(c))); !errors.Is(err, ErrTree) {
			t.Errorf("%s: got %v, want ErrTree", name, err)
		}
	}
}

func TestUserHooksDoNotRunInTheClone(t *testing.T) {
	hooks, log := t.TempDir(), filepath.Join(t.TempDir(), "log")
	script := []byte("#!/bin/sh\npwd >> '" + log + "'\n")
	for _, hook := range []string{"pre-push", "reference-transaction", "post-commit"} {
		if err := os.WriteFile(filepath.Join(hooks, hook), script, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	config := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(config, []byte("[core]\n\thooksPath = "+filepath.ToSlash(hooks)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_CONFIG_GLOBAL", config)

	r := newClone(t, newRemote(t))
	id := commit(t, r, nil, map[string][]byte{"f": []byte("x")}, "")
	push(t, r, id)
	if err := r.Accept(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	// The remote here is a folder on this computer, and git acts as its server.
	// Hooks may run there, as they would on any Git server, but not in the clone.
	ran, err := os.ReadFile(log)
	if err != nil {
		t.Fatalf("the hooks never ran at all, so this test proves nothing: %v", err)
	}
	for dir := range strings.Lines(string(ran)) {
		if filepath.Base(strings.TrimSpace(dir)) != "remote.git" {
			t.Errorf("a hook ran in %s", dir)
		}
	}
}

func TestCheckRemote(t *testing.T) {
	const token = "FAKEtoken"
	good := []string{
		"https://github.com/demo/vault.git", "git@github.com:demo/vault.git", "ssh://git@example.com:22/demo/vault",
		"github-work:demo/vault.git", "file:///srv/vault.git", t.TempDir(),
	}
	bad := []string{
		"", "vault.git", "../vault.git", "--upload-pack=" + token, "-x@host:y",
		"http://github.com/demo/vault", "git://github.com/demo/vault", "ext::sh -c " + token, "ext::" + token,
		"https://" + token + "@github.com/demo/vault", "https://u:" + token + "@github.com/demo/vault",
		"ssh://u:" + token + "@host/x", "ssh://-oProxyCommand=" + token + "/x", "https://github.com/a b", "https:///x", "git@host:a\nb",
	}
	for _, remote := range good {
		if err := CheckRemote(remote); err != nil {
			t.Errorf("%q was refused", remote)
		}
	}
	for _, remote := range bad {
		if err := CheckRemote(remote); !errors.Is(err, ErrRemote) {
			t.Errorf("%q was accepted", remote)
		} else if strings.Contains(err.Error(), token) {
			t.Errorf("the error for %q quotes it", remote)
		}
	}
}

func TestWebAddress(t *testing.T) {
	for remote, want := range map[string]string{
		"https://git.example.com/a/b":       "https://git.example.com/a/b",
		"git@github.com:a/b.git":            "https://github.com/a/b.git",
		"ssh://git@gitlab.com:22/a/b.git":   "https://gitlab.com/a/b.git",
		"git@GitHub.com:/a/b":               "https://github.com/a/b",
		"github-work:a/b.git":               "",
		"git@git.internal.example.com:a/b":  "",
		"ssh://git@github.com.evil.test/a/": "",
	} {
		if got := webAddress(remote); got != want {
			t.Errorf("webAddress(%q) = %q, want %q", remote, got, want)
		}
	}
}

func TestProbe(t *testing.T) {
	remote := newRemote(t)
	if _, err := run(t.Context(), nil, "--git-dir="+remote, "update-server-info"); err != nil {
		t.Fatal(err)
	}
	files := http.FileServer(http.Dir(filepath.Dir(remote)))
	open := httptest.NewServer(files)
	defer open.Close()
	locked := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			w.Header().Set("WWW-Authenticate", `Basic realm="x"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		files.ServeHTTP(w, r)
	}))
	defer locked.Close()

	// Credentials the user has stored must not make a private vault look public.
	home := t.TempDir()
	host := strings.TrimPrefix(locked.URL, "http://")
	machine, _, _ := strings.Cut(host, ":")
	if err := os.WriteFile(filepath.Join(home, ".netrc"), []byte("machine "+machine+" login u password FAKE\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)

	if got := probe(t.Context(), open.URL+"/remote.git", "http"); got != Public {
		t.Errorf("an open repository is reported as %d", got)
	}
	if got := probe(t.Context(), locked.URL+"/remote.git", "http"); got != NotPublic {
		t.Errorf("a protected repository is reported as %d", got)
	}
	open.Close()
	if got := probe(t.Context(), open.URL+"/remote.git", "http"); got != Unknown {
		t.Errorf("an unreachable host is reported as %d", got)
	}
	if got := Probe(t.Context(), remote); got != Local {
		t.Errorf("a local path is reported as %d", got)
	}
}

func TestErrorsAreCleaned(t *testing.T) {
	got := clean("fatal: \x1b[31mhttps://user:FAKEtoken@example.com/x\x1b[0m\n  not found\u009b2J\n")
	if strings.Contains(got, "FAKEtoken") || strings.ContainsAny(got, "\x1b\n\u009b") || !strings.Contains(got, "https://example.com/x") {
		t.Errorf("clean gave %q", got)
	}
	_, err := run(t.Context(), nil, "--git-dir="+t.TempDir(), "rev-parse", "HEAD")
	if gitErr, ok := errors.AsType[*Error](err); !ok || gitErr.Command != "rev-parse" {
		t.Errorf("got %v", err)
	}
}

func TestEnvironmentDropsGitRedirects(t *testing.T) {
	env := environment([]string{"PATH=/bin", "GIT_DIR=/x", "GIT_TRACE=/x", "GIT_CONFIG_COUNT=1", "GIT_SSH_COMMAND=ssh -v", "LANG=fr_FR"})
	for _, name := range []string{"GIT_DIR", "GIT_TRACE", "GIT_CONFIG_COUNT", "LANG"} {
		if slices.ContainsFunc(env, func(e string) bool { return strings.HasPrefix(e, name+"=") }) {
			t.Errorf("%s was passed on", name)
		}
	}
	if !slices.Contains(env, "GIT_SSH_COMMAND=ssh -v") || !slices.Contains(env, "PATH=/bin") {
		t.Error("a needed variable was dropped")
	}
}

func newSigner(t *testing.T, name string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if out, err := exec.CommandContext(context.Background(), "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "demo", "-f", path).CombinedOutput(); err != nil {
		t.Skipf("ssh-keygen is not available: %v %s", err, out)
	}
	return path
}

func TestSignatures(t *testing.T) {
	ctx := t.Context()
	mine, other := newSigner(t, "mine"), newSigner(t, "other")
	key, err := ReadSigner(mine)
	if err != nil {
		t.Fatal(err)
	}
	signers := filepath.Join(t.TempDir(), "signers")
	if err := os.WriteFile(signers, SignersFile([]string{key}), 0o600); err != nil {
		t.Fatal(err)
	}

	r := newClone(t, newRemote(t))
	sign := func(parent, with string) string {
		id, err := r.Commit(ctx, nil, map[string][]byte{"f": []byte(parent + with)}, parent, with)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	verify := func(from, to string) error { return r.VerifySignatures(ctx, from, to, signers, []string{key}) }

	first := sign("", mine)
	second := sign(first, mine)
	unsigned := sign(second, "")
	stranger := sign(second, other)
	hidden := sign(unsigned, mine)

	if err := errors.Join(verify("", first), verify(first, second), verify(second, second)); err != nil {
		t.Errorf("trusted commits were refused: %v", err)
	}
	for name, to := range map[string]string{"unsigned": unsigned, "signed by a stranger": stranger, "unsigned below a signed one": hidden} {
		if err := verify(second, to); !errors.Is(err, ErrSignature) {
			t.Errorf("%s: got %v, want ErrSignature", name, err)
		}
	}
	if err := verify("", unsigned); !errors.Is(err, ErrSignature) {
		t.Errorf("unsigned first commit: got %v", err)
	}
}

func TestReadSignerRefusesOtherFiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.pub")
	for _, content := range []string{"", "FAKE", "ssh-ed25519 notbase64!", "ssh-ed25519 RkFLRQ==", "ssh-ed25519 AAAA x\nssh-ed25519 AAAA y\n"} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadSigner(path); err == nil {
			t.Errorf("%q was accepted", content)
		}
	}
}
