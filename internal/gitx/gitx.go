// Package gitx runs the system git for the local vault clone.
//
// The clone is a bare repository: there are no checked-out files. That removes
// whole classes of problems with an untrusted remote, such as symlinks, hooks
// and filters, and it means a new commit only becomes current once every step
// has succeeded. Git is always called with an argument list, never a shell.
package gitx

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const (
	branch   = "refs/heads/main"
	incoming = "refs/keyharbor/incoming"

	// maxBlob bounds one vault file and maxTotal a whole snapshot, because the
	// remote is not trusted to send sensible sizes.
	maxBlob  = 32 << 20
	maxTotal = 512 << 20
)

var (
	// ErrRejected means the remote refused the push, so nothing was saved.
	ErrRejected = errors.New("the remote refused the change because it has newer commits. Nothing was saved. Run the command again")
	// ErrUnconfirmed means the connection failed at a point where the remote
	// may or may not have the new commit.
	ErrUnconfirmed = errors.New("could not confirm that the remote saved the change")
	// ErrNoVault means the remote has no main branch.
	ErrNoVault = errors.New("the remote has no main branch")
	// ErrTree means a commit holds something other than plain files.
	ErrTree = errors.New("the vault contains something other than plain files")
)

// Repo is the local bare clone.
type Repo struct{ dir string }

// Error is a failed git command. It carries git's own message.
type Error struct {
	Command string
	Message string
	Code    int
}

func (e *Error) Error() string {
	if e.Message == "" {
		return fmt.Sprintf("git %s failed", e.Command)
	}
	return fmt.Sprintf("git %s failed: %s", e.Command, e.Message)
}

// Init creates an empty clone at dir that is connected to remote.
func Init(ctx context.Context, dir, remote string) (*Repo, error) {
	if err := CheckRemote(remote); err != nil {
		return nil, err
	}
	// Git would create the directory with the user's umask, which is often open
	// to others, so create it first.
	if err := os.Mkdir(dir, 0o700); err != nil {
		return nil, err
	}
	// An empty template keeps the user's template hooks out of the clone.
	if _, err := run(ctx, nil, "init", "--quiet", "--bare", "--template=", "--initial-branch=main", "--", dir); err != nil {
		return nil, err
	}
	r := &Repo{dir}
	if _, err := r.git(ctx, nil, "config", "--local", "remote.origin.url", remote); err != nil {
		return nil, err
	}
	return r, nil
}

// Open returns the clone at dir. It must exist.
func Open(dir string) (*Repo, error) {
	if info, err := os.Lstat(dir); err != nil || !info.IsDir() {
		return nil, errors.New("the local vault clone is missing. Run 'keyharbor sync' to download it again")
	}
	return &Repo{dir}, nil
}

// Refs returns how many refs a remote has. A brand-new repository has none.
func Refs(ctx context.Context, remote string) (int, error) {
	if err := CheckRemote(remote); err != nil {
		return 0, err
	}
	out, err := run(ctx, nil, "ls-remote", "--", remote)
	return bytes.Count(out, []byte("\n")), err
}

// Fetch downloads the remote's main branch and returns its newest commit. It
// does not change which commit is current.
func (r *Repo) Fetch(ctx context.Context) (string, error) {
	// The leading "+" lets us see a rewritten history, so it can be reported.
	_, err := r.git(ctx, nil, "fetch", "--quiet", "--no-tags", "--no-write-fetch-head", "--no-recurse-submodules",
		"origin", "+"+branch+":"+incoming)
	if gitErr, ok := errors.AsType[*Error](err); ok && strings.Contains(gitErr.Message, "couldn't find remote ref") {
		return "", ErrNoVault
	}
	if err != nil {
		return "", err
	}
	return r.resolve(ctx, incoming)
}

func (r *Repo) resolve(ctx context.Context, ref string) (string, error) {
	out, err := r.git(ctx, nil, "rev-parse", "--verify", "--quiet", "--end-of-options", ref+"^{commit}")
	return strings.TrimSpace(string(out)), err
}

// Has reports whether the clone holds a commit.
func (r *Repo) Has(ctx context.Context, commit string) bool {
	_, err := r.resolve(ctx, commit)
	return err == nil
}

// IsAncestor reports whether older is newer itself or part of its history.
func (r *Repo) IsAncestor(ctx context.Context, older, newer string) (bool, error) {
	_, err := r.git(ctx, nil, "merge-base", "--is-ancestor", older, newer)
	if gitErr, ok := errors.AsType[*Error](err); ok && gitErr.Code == 1 {
		return false, nil
	}
	return err == nil, err
}

// Tree maps the path of every file in a commit to its Git object ID.
type Tree map[string]string

// Tree lists the files in a commit. It refuses symlinks, submodules,
// executables and oversized files.
func (r *Repo) Tree(ctx context.Context, commit string) (Tree, error) {
	out, err := r.git(ctx, nil, "ls-tree", "-r", "-z", "--long", "--full-tree", commit)
	if err != nil {
		return nil, err
	}
	tree, total := Tree{}, 0
	for entry := range strings.SplitSeq(strings.TrimSuffix(string(out), "\x00"), "\x00") {
		if entry == "" {
			continue
		}
		meta, path, ok := strings.Cut(entry, "\t")
		fields := strings.Fields(meta)
		if !ok || len(fields) != 4 || fields[0] != "100644" || fields[1] != "blob" {
			return nil, ErrTree
		}
		size, err := strconv.Atoi(fields[3])
		if total += size; err != nil || size > maxBlob || total > maxTotal {
			return nil, errors.New("the vault contains a file that is too large")
		}
		tree[path] = fields[2]
	}
	return tree, nil
}

// Read returns the content of the given files.
func (r *Repo) Read(ctx context.Context, tree Tree, paths []string) (map[string][]byte, error) {
	var request bytes.Buffer
	for _, path := range paths {
		id, ok := tree[path]
		if !ok {
			return nil, errors.New("the vault is missing a file")
		}
		request.WriteString(id + "\n")
	}
	out, err := r.git(ctx, request.Bytes(), "cat-file", "--batch")
	if err != nil {
		return nil, err
	}

	// Each answer is "<id> blob <size>\n<content>\n".
	corrupt := errors.New("the local vault clone is damaged")
	files, rest := make(map[string][]byte, len(paths)), out
	for _, path := range paths {
		header, body, ok := bytes.Cut(rest, []byte("\n"))
		fields := strings.Fields(string(header))
		if !ok || len(fields) != 3 || fields[0] != tree[path] || fields[1] != "blob" {
			return nil, corrupt
		}
		size, err := strconv.Atoi(fields[2])
		if err != nil || size < 0 || size+1 > len(body) {
			return nil, corrupt
		}
		files[path], rest = body[:size:size], body[size+1:]
	}
	return files, nil
}

// Commit stores a new commit made of base plus the changed files, on top of
// parent (or as the first commit if parent is empty). A nil file is deleted.
// Nothing points at the new commit until Push and Accept succeed.
//
// The commit reveals as little as possible: a fixed author, a fixed message
// and a UTC timestamp. signingKey is the path of an SSH key, or empty.
func (r *Repo) Commit(ctx context.Context, base Tree, changed map[string][]byte, parent, signingKey string) (string, error) {
	next := Tree{}
	maps.Copy(next, base)
	for path, content := range changed {
		if content == nil {
			delete(next, path)
			continue
		}
		id, err := r.git(ctx, content, "hash-object", "-w", "--stdin")
		if err != nil {
			return "", err
		}
		next[path] = strings.TrimSpace(string(id))
	}

	root, err := r.writeTree(ctx, next, "")
	if err != nil {
		return "", err
	}
	var args []string
	if signingKey != "" {
		args = append(args, "-c", "gpg.format=ssh", "-c", "user.signingKey="+signingKey)
	}
	args = append(args, "commit-tree", "-m", "Update vault")
	if parent != "" {
		args = append(args, "-p", parent)
	}
	if signingKey != "" {
		args = append(args, "-S")
	}
	out, err := r.git(ctx, nil, append(args, root)...)
	return strings.TrimSpace(string(out)), err
}

// writeTree stores the files under prefix and returns the tree's ID.
func (r *Repo) writeTree(ctx context.Context, files Tree, prefix string) (string, error) {
	var list bytes.Buffer
	done := map[string]bool{}
	for _, path := range slices.Sorted(maps.Keys(files)) {
		rest, ok := strings.CutPrefix(path, prefix)
		if !ok {
			continue
		}
		dir, _, nested := strings.Cut(rest, "/")
		if !nested {
			fmt.Fprintf(&list, "100644 blob %s\t%s\x00", files[path], rest)
		} else if !done[dir] {
			done[dir] = true
			id, err := r.writeTree(ctx, files, prefix+dir+"/")
			if err != nil {
				return "", err
			}
			fmt.Fprintf(&list, "040000 tree %s\t%s\x00", id, dir)
		}
	}
	out, err := r.git(ctx, list.Bytes(), "mktree", "-z")
	return strings.TrimSpace(string(out)), err
}

// Push sends a commit to the remote's main branch. It never forces, so the
// remote refuses the commit unless it builds on what the remote already has.
func (r *Repo) Push(ctx context.Context, commit string) error {
	out, err := r.git(ctx, nil, "push", "--porcelain", "--no-verify", "--no-follow-tags", "--recurse-submodules=no",
		"origin", commit+":"+branch)
	if err == nil {
		return nil
	}
	for line := range strings.SplitSeq(string(out), "\n") {
		if !strings.HasPrefix(line, "!") {
			continue
		}
		if strings.Contains(line, "[rejected]") {
			return ErrRejected
		}
		return fmt.Errorf("the remote refused the change, and nothing was saved: %w", err)
	}
	return fmt.Errorf("%w. Run 'keyharbor sync' to find out: %w", ErrUnconfirmed, err)
}

// Accept makes commit the current one.
func (r *Repo) Accept(ctx context.Context, commit string) error {
	_, err := r.git(ctx, nil, "update-ref", branch, commit)
	return err
}

// Check looks for damage in the clone.
func (r *Repo) Check(ctx context.Context) error {
	_, err := r.git(ctx, nil, "fsck", "--full", "--strict", "--no-dangling", "--no-progress")
	return err
}

func (r *Repo) git(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
	return run(ctx, stdin, append([]string{"--git-dir=" + r.dir}, args...)...)
}

// safety settings override the user's Git configuration for every call.
var safety = []string{
	"-c", "core.hooksPath=" + os.DevNull,
	"-c", "core.fsmonitor=false",
	"-c", "protocol.allow=never",
	"-c", "protocol.https.allow=always",
	"-c", "protocol.ssh.allow=always",
	"-c", "protocol.file.allow=always",
	"-c", "transfer.fsckObjects=true",
	"-c", "fetch.fsckObjects=true",
	"-c", "receive.fsckObjects=true",
}

func run(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
	return runEnv(ctx, environment(os.Environ()), stdin, append(slices.Clone(safety), args...)...)
}

func runEnv(ctx context.Context, env []string, stdin []byte, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Env = env
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var out, problems bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &limited{w: &problems, left: 64 << 10}
	err := cmd.Run()
	if err == nil {
		return out.Bytes(), nil
	}
	if errors.Is(err, exec.ErrNotFound) {
		return nil, errors.New("git is not installed")
	}
	return out.Bytes(), &Error{Command: subcommand(args), Message: clean(problems.String()), Code: cmd.ProcessState.ExitCode()}
}

// limited keeps the start of a stream and drops the rest.
type limited struct {
	w    io.Writer
	left int
}

func (l *limited) Write(p []byte) (int, error) {
	if keep := min(len(p), l.left); keep > 0 {
		_, _ = l.w.Write(p[:keep])
		l.left -= keep
	}
	return len(p), nil
}

// subcommand finds "push" in "-c a=b --git-dir=x push origin".
func subcommand(args []string) string {
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "-c":
			i++
		case !strings.HasPrefix(args[i], "-"):
			return args[i]
		}
	}
	return ""
}

var credentials = regexp.MustCompile(`://[^/\s@]+@`)

// clean removes credentials and terminal control characters from git's output,
// part of which is written by the remote server.
func clean(message string) string {
	message = credentials.ReplaceAllString(message, "://")
	message = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return ' '
		}
		if r < ' ' || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return -1
		}
		return r
	}, message)
	return strings.Join(strings.Fields(message), " ")
}

// keepGit lists the Git variables that are passed on. The rest could redirect
// git to another repository or write traces to a file.
var keepGit = []string{
	"GIT_ASKPASS", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_NOSYSTEM", "GIT_CONFIG_SYSTEM", "GIT_EXEC_PATH",
	"GIT_SSH", "GIT_SSH_COMMAND", "GIT_SSH_VARIANT", "GIT_SSL_CAINFO", "GIT_SSL_CAPATH", "GIT_TERMINAL_PROMPT",
}

func environment(from []string) []string {
	var env []string
	for _, entry := range from {
		name, _, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(name, "GIT_") && !slices.Contains(keepGit, name) {
			continue
		}
		if name == "TZ" || strings.HasPrefix(name, "LC_") || strings.HasPrefix(name, "LANG") {
			continue
		}
		env = append(env, entry)
	}
	return append(env,
		"LC_ALL=C", "TZ=UTC",
		"GIT_AUTHOR_NAME=KeyHarbor", "GIT_AUTHOR_EMAIL=keyharbor@localhost",
		"GIT_COMMITTER_NAME=KeyHarbor", "GIT_COMMITTER_EMAIL=keyharbor@localhost",
	)
}
