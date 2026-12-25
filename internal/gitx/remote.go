package gitx

import (
	"context"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// ErrRemote means a remote address is not one KeyHarbor accepts. The address
// is not quoted, because it may contain a token.
var ErrRemote = errors.New("the remote must be an https:// or ssh:// address, user@host:path, or a full local path, with no password or token in it")

var (
	scpStyle = regexp.MustCompile(`^(?:[A-Za-z0-9._-]+@)?([A-Za-z0-9][A-Za-z0-9.-]*):([^:].*)$`)
	blanks   = regexp.MustCompile(`[\x00-\x20\x7f]`)
)

// CheckRemote refuses addresses that contain credentials, use an unencrypted
// or command-running transport, or could be read as an option.
func CheckRemote(remote string) error {
	if filepath.IsAbs(remote) {
		return nil
	}
	if remote == "" || strings.HasPrefix(remote, "-") || blanks.MatchString(remote) {
		return ErrRemote
	}
	scheme, _, hasScheme := strings.Cut(remote, "://")
	if !hasScheme {
		if scpStyle.MatchString(remote) {
			return nil
		}
		return ErrRemote
	}
	u, err := url.Parse(remote)
	if err != nil {
		return ErrRemote
	}
	_, hasPassword := u.User.Password()
	switch scheme {
	case "file":
		return nil
	case "https":
		// A token can also be placed where the user name goes.
		if u.User == nil && u.Host != "" {
			return nil
		}
	case "ssh":
		if !hasPassword && u.Host != "" && !strings.HasPrefix(u.Host, "-") {
			return nil
		}
	}
	return ErrRemote
}

// Visibility says who can read a remote.
type Visibility int

// What Probe can find out.
const (
	Unknown Visibility = iota
	Public
	NotPublic
	Local
)

// webHosts serve the same repository over ssh and https, which makes it
// possible to check an ssh remote.
var webHosts = []string{"github.com", "gitlab.com", "bitbucket.org", "codeberg.org"}

// Probe finds out whether anyone on the internet can read the remote, by
// trying to read it with no credentials at all. It contacts only the host the
// vault is already stored on.
func Probe(ctx context.Context, remote string) Visibility {
	if filepath.IsAbs(remote) || strings.HasPrefix(remote, "file://") {
		return Local
	}
	address := webAddress(remote)
	if address == "" {
		return Unknown
	}
	return probe(ctx, address, "https")
}

// webAddress returns the https form of a remote, or "" if there is none.
func webAddress(remote string) string {
	if strings.HasPrefix(remote, "https://") {
		return remote
	}
	host, path := "", ""
	if u, err := url.Parse(remote); err == nil && u.Scheme == "ssh" {
		host, path = u.Hostname(), strings.TrimPrefix(u.Path, "/")
	} else if m := scpStyle.FindStringSubmatch(remote); m != nil {
		host, path = m[1], strings.TrimPrefix(m[2], "/")
	}
	if !slices.Contains(webHosts, strings.ToLower(host)) {
		return ""
	}
	return "https://" + strings.ToLower(host) + "/" + path
}

func probe(ctx context.Context, address, protocol string) Visibility {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	// An empty home hides every place git and curl look for credentials,
	// including .netrc.
	empty, err := os.MkdirTemp("", "keyharbor-probe-")
	if err != nil {
		return Unknown
	}
	defer func() { _ = os.RemoveAll(empty) }()
	env := []string{
		"PATH=" + os.Getenv("PATH"), "SystemRoot=" + os.Getenv("SystemRoot"),
		"HOME=" + empty, "USERPROFILE=" + empty, "XDG_CONFIG_HOME=" + empty,
		"GIT_CONFIG_GLOBAL=" + os.DevNull, "GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0", "LC_ALL=C",
	}
	_, err = runEnv(ctx, env, nil, "-c", "protocol.allow=never", "-c", "protocol."+protocol+".allow=always",
		"-c", "credential.helper=", "ls-remote", "--", address)
	if err == nil {
		return Public
	}
	for _, sign := range []string{"terminal prompts disabled", "could not read Username", "Authentication failed", "Access denied"} {
		if strings.Contains(err.Error(), sign) {
			return NotPublic
		}
	}
	return Unknown
}

// IsIgnored reports whether the Git repository at root ignores path. Files that
// are already tracked count as not ignored.
func IsIgnored(ctx context.Context, root, path string) (bool, error) {
	_, err := run(ctx, nil, "-C", root, "check-ignore", "--quiet", "--", path)
	if gitErr, ok := errors.AsType[*Error](err); ok && gitErr.Code == 1 {
		return false, nil
	}
	return err == nil, err
}

// Version returns the version of the installed git.
func Version(ctx context.Context) (string, error) {
	out, err := run(ctx, nil, "version")
	return strings.TrimPrefix(strings.TrimSpace(string(out)), "git version "), err
}
