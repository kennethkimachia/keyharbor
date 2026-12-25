// Package e2e runs keyharbor as separate processes on a real terminal device,
// the way a person would use it.
package e2e

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

const (
	pass    = "FAKE correct horse battery"
	newPass = "FAKE another long passphrase"
	fakeOne = "FAKE_paystack_key_123"
	fakeTwo = "FAKE_clerk_secret_456"
)

// user is a person with a computer. Their home directory holds everything
// KeyHarbor stores locally.
type user struct {
	t      *testing.T
	home   string
	remote string
	// typed collects all that appeared on their screen, except the recovery
	// sheet itself.
	screen strings.Builder
}

func newUser(t *testing.T, remote string) *user {
	t.Helper()
	return &user{t: t, home: t.TempDir(), remote: remote}
}

func (u *user) options() options {
	return options{dir: u.home, env: []string{
		"HOME=" + u.home, "PATH=" + os.Getenv("PATH"), "TERM=xterm",
		"GIT_CONFIG_GLOBAL=" + os.DevNull, "GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0",
		// By default the race detector makes every process wait a second to exit.
		"GORACE=atexit_sleep_ms=20",
	}}
}

func (u *user) start(args ...string) *terminal {
	u.t.Helper()
	return start(u.t, u.options(), args...)
}

// finish waits for success and returns standard output.
func (u *user) finish(p *terminal) string {
	u.t.Helper()
	code := p.wait()
	u.screen.WriteString(p.all() + p.out.String() + p.err.String())
	if code != 0 {
		u.t.Fatalf("exit code %d: %s", code, p.err.String())
	}
	return p.out.String()
}

// open runs a command that needs only the passphrase.
func (u *user) open(passphrase string, args ...string) string {
	u.t.Helper()
	p := u.start(args...)
	p.answer("Passphrase: ", passphrase)
	return u.finish(p)
}

type sheet struct{ key, code string }

func (u *user) init() sheet {
	u.t.Helper()
	p := u.start("init", "--remote", u.remote, "--device-name", "laptop")
	p.answer("New passphrase: ", pass)
	p.answer("Repeat it: ", pass)
	shown := p.expect("Press Enter once you have saved both: ")
	s := sheet{
		key:  regexp.MustCompile(`AGE-SECRET-KEY-PQ-1[A-Z0-9]+`).FindString(shown),
		code: regexp.MustCompile(`[A-Z2-7]{5}(-[A-Z2-7]{5}){3}`).FindString(shown),
	}
	if s.key == "" || s.code == "" {
		u.t.Fatal("the recovery sheet was not shown")
	}
	p.send("\n")

	p.expect("Enter the recovery key from your saved copy: ")
	before := p.all()
	if i := strings.LastIndex(before, "\x1b[?1049l"); i < strings.LastIndex(before, s.key) {
		u.t.Error("the recovery key was still on screen when it was asked for")
	}
	if p.echoes() {
		u.t.Error("the recovery key would be shown while it is typed")
	}
	p.send(s.key + "\n")
	p.answer("Enter the check code: ", s.code)
	if code := p.wait(); code != 0 {
		u.t.Fatalf("init exited with %d: %s", code, p.err.String())
	}
	if after := p.all()[len(before):]; strings.Contains(after, s.key) {
		u.t.Error("typing the recovery key showed it")
	}
	if strings.Contains(p.out.String()+p.err.String(), s.key) {
		u.t.Error("the recovery key went to standard output or error, where it could be redirected")
	}
	return s
}

func newRemote(t *testing.T) string {
	t.Helper()
	remote := filepath.Join(t.TempDir(), "remote.git")
	if out, err := exec.Command("git", "init", "--quiet", "--bare", "--initial-branch=main", remote).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	return remote
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestLoseEverythingAndRestore is the reason KeyHarbor exists: the computer is
// gone, and only the remote and the recovery sheet are left.
func TestLoseEverythingAndRestore(t *testing.T) {
	u := newUser(t, newRemote(t))
	recovery := u.init()

	multiline := "-----BEGIN FAKE KEY-----\nabc=#$'\"\n-----END FAKE KEY-----"
	write(t, filepath.Join(u.home, "vars"), "PAYSTACK_KEY="+fakeOne+"\nPEM=\""+strings.ReplaceAll(multiline, `"`, `\"`)+"\"\n")
	u.open(pass, "import", "vars", "-p", "demo-shop", "-e", "production", "--create")
	p := u.start("set", "CLERK_KEY", "-p", "demo-shop", "-e", "production", "--service", "clerk")
	p.answer("Passphrase: ", pass)
	p.answer("Value for CLERK_KEY", fakeTwo)
	u.finish(p)
	u.open(pass, "sync")

	export := func(u *user, passphrase string) string {
		p := u.start("export", "-p", "demo-shop", "-e", "production", "-o", "exported")
		p.answer("Passphrase: ", passphrase)
		p.answer("Type export", "export")
		u.finish(p)
		data, err := os.ReadFile(filepath.Join(u.home, "exported"))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	before := export(u, pass)
	if !strings.Contains(before, fakeOne) || !strings.Contains(before, fakeTwo) {
		t.Fatal("the export is missing values")
	}

	// Lose the computer.
	if err := os.RemoveAll(u.home); err != nil {
		t.Fatal(err)
	}

	fresh := newUser(t, u.remote)
	p = fresh.start("restore", "--remote", u.remote, "--device-name", "new-laptop")
	p.answer("Recovery key: ", recovery.key)
	p.answer("Check code: ", recovery.code)
	p.answer("New passphrase: ", newPass)
	p.answer("Repeat it: ", newPass)
	p.answer("press Enter to remove it: ", "")
	fresh.finish(p)

	if after := export(fresh, newPass); after != before {
		t.Error("the restored values are different")
	}
	if out := fresh.open(newPass, "doctor"); strings.Contains(out, "FAIL") || strings.Contains(out, " laptop ") {
		t.Errorf("doctor after the restore:\n%s", out)
	}

	for _, secret := range []string{fakeOne, fakeTwo, pass, newPass, recovery.key, "BEGIN FAKE KEY"} {
		if strings.Contains(u.screen.String()+fresh.screen.String(), secret) {
			t.Errorf("a secret appeared on screen: %.8s...", secret)
		}
	}
}

func TestRunPassesVariablesSignalsAndExitCodes(t *testing.T) {
	u := newUser(t, newRemote(t))
	u.init()
	p := u.start("set", "PAYSTACK_KEY", "-p", "demo", "-e", "development", "--create")
	p.answer("Passphrase: ", pass)
	p.answer("Value for PAYSTACK_KEY", fakeOne)
	u.finish(p)
	run := func(script string) *terminal {
		p := u.start("run", "-p", "demo", "-e", "development", "--", "sh", "-c", script)
		p.answer("Passphrase: ", pass)
		return p
	}

	if p = run(`printf %s "$PAYSTACK_KEY"`); p.wait() != 0 || p.out.String() != fakeOne {
		t.Errorf("the variable did not arrive: %s", p.err.String())
	}
	if code := run("exit 42").wait(); code != 42 {
		t.Errorf("exit code %d, want 42", code)
	}

	// The command decides what to do with a signal, and its answer comes back.
	p = run(`trap 'exit 7' TERM; echo ready > /dev/tty; while :; do sleep 0.05; done`)
	p.expect("ready")
	if err := p.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if code := p.wait(); code != 7 {
		t.Errorf("after a handled signal the exit code is %d, want 7", code)
	}

	// Hardening is for keyharbor only and must not change how the command runs.
	// The usual limit is 0, the same as the hardened one, so raise it first.
	var limit unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_CORE, &limit); err != nil {
		t.Fatal(err)
	}
	limit.Cur = min(1<<20, limit.Max)
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &limit); err != nil {
		t.Fatal(err)
	}
	want, err := exec.Command("sh", "-c", "ulimit -c").Output()
	if err != nil {
		t.Fatal(err)
	}
	if p = run("ulimit -c"); p.wait() != 0 || p.out.String() != string(want) {
		t.Errorf("the command's core limit is %q, want %q", p.out.String(), want)
	}
}

func TestRevealOnATerminal(t *testing.T) {
	u := newUser(t, newRemote(t))
	u.init()
	p := u.start("set", "PAYSTACK_KEY", "-p", "demo", "-e", "development", "--create")
	p.answer("Passphrase: ", pass)
	p.answer("Value for PAYSTACK_KEY", fakeOne)
	u.finish(p)

	for reveal, want := range map[bool]string{true: fakeOne, false: "********"} {
		args := []string{"show", "demo"}
		if reveal {
			args = append(args, "--reveal")
		}
		o := u.options()
		o.outputToUs = true
		p := start(t, o, args...)
		p.answer("Passphrase: ", pass)
		p.expect(want)
		if code := p.wait(); code != 0 || strings.Contains(p.all(), fakeOne) != reveal {
			t.Errorf("reveal=%v: exit code %d, or the wrong thing was shown", reveal, code)
		}
	}
}

func TestHiddenPromptEdgeCases(t *testing.T) {
	u := newUser(t, newRemote(t))
	u.init()
	ask := func() *terminal {
		p := u.start("set", "KEY", "-p", "demo", "-e", "development", "--create")
		p.answer("Passphrase: ", pass)
		p.expect("Value for KEY (demo, development): ")
		return p
	}

	p := ask()
	if p.echoes() {
		t.Error("the prompt shows what is typed")
	}
	p.send("\x03")
	if code := p.wait(); code != 130 {
		t.Errorf("Ctrl-C gave exit code %d, want 130", code)
	}

	p = ask()
	p.send(fakeOne + "\n" + fakeTwo + "\n")
	if code := p.wait(); code != 1 || !strings.Contains(p.err.String(), "more than one line") {
		t.Errorf("a multiline paste gave %d: %s", code, p.err.String())
	}
	if strings.Contains(p.all(), "FAKE") {
		t.Error("part of the paste was shown")
	}

	p = ask()
	p.send(strings.Repeat("x", 6000) + "\n")
	if code := p.wait(); code != 1 || !strings.Contains(p.err.String(), "too long") {
		t.Errorf("a very long value gave %d: %s", code, p.err.String())
	}

	if out := u.open(pass, "list"); strings.Contains(out, "demo") {
		t.Error("a cancelled prompt still saved something")
	}
}

// TestInterruptRestoresTheTerminal keeps the terminal open in the parent, so
// its settings can be read after keyharbor has gone.
func TestInterruptRestoresTheTerminal(t *testing.T) {
	u := newUser(t, newRemote(t))
	p := u.start("init", "--remote", u.remote, "--device-name", "laptop")
	p.answer("New passphrase: ", pass)
	p.answer("Repeat it: ", pass)
	p.answer("Press Enter", "")
	p.expect("Enter the recovery key")
	keep, err := os.OpenFile(terminalPath(t, p), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if p.echoes() {
		t.Error("the recovery key would be shown")
	}
	p.send("\x03")
	if err := p.cmd.Wait(); err == nil {
		t.Error("Ctrl-C did not stop init")
	}
	if !p.echoes() {
		t.Error("the terminal was left hiding everything typed")
	}
	_ = keep.Close()
	<-p.done
	if left, err := os.ReadDir(filepath.Join(u.home, ".config")); err != nil || len(left) != 0 {
		t.Errorf("an interrupted init left files behind: %v, %v", left, err)
	}
}

func terminalPath(t *testing.T, p *terminal) string {
	t.Helper()
	number, err := unix.IoctlGetInt(int(p.screen.Fd()), unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Join("/dev/pts", strconv.Itoa(number))
}

func TestWithoutATerminal(t *testing.T) {
	u := newUser(t, newRemote(t))
	u.init()
	cmd := exec.Command(os.Args[0], "list")
	cmd.Env = append(u.options().env, childVariable+"=1")
	cmd.Stdin = strings.NewReader(pass + "\n")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "needs a terminal") {
		t.Errorf("got %v: %s", err, out)
	}
}
