package e2e

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/kennethkimachia/keyharbor/internal/cli"
	"github.com/kennethkimachia/keyharbor/internal/harden"
)

const childVariable = "KEYHARBOR_E2E_CHILD"

// TestMain lets the test binary stand in for keyharbor. It behaves the same,
// except that unlocking the key file is cheap; the real setting would use
// 256 MB and a second for every command.
func TestMain(m *testing.M) {
	if os.Getenv(childVariable) == "1" {
		os.Unsetenv(childVariable)
		app := cli.New()
		app.WorkFactor = 4
		app.BeforeExec = harden.Process()
		os.Exit(app.Run(context.Background(), os.Args[1:]))
	}
	os.Exit(m.Run())
}

// terminal is one keyharbor process attached to its own pseudo-terminal.
type terminal struct {
	t        *testing.T
	cmd      *exec.Cmd
	screen   *os.File // Our side of the pseudo-terminal.
	out, err bytes.Buffer
	done     chan struct{}

	mu   sync.Mutex
	seen bytes.Buffer // Everything that appeared on the terminal.
	read int          // How much of seen expect has consumed.
}

type options struct {
	env        []string
	dir        string
	stdin      string
	outputToUs bool // Send standard output to the terminal, not to a pipe.
}

func start(t *testing.T, o options, args ...string) *terminal {
	t.Helper()
	screen, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("no pseudo-terminals here: %v", err)
	}
	fd := int(screen.Fd())
	if err := unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	number, err := unix.IoctlGetInt(fd, unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	child, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", number), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer child.Close()

	p := &terminal{t: t, screen: screen, done: make(chan struct{})}
	p.cmd = exec.CommandContext(t.Context(), os.Args[0], args...)
	p.cmd.Env = append(o.env, childVariable+"=1")
	p.cmd.Dir = o.dir
	p.cmd.Stdin = strings.NewReader(o.stdin)
	p.cmd.Stdout, p.cmd.Stderr = &p.out, &p.err
	if o.outputToUs {
		p.cmd.Stdout = child
	}
	p.cmd.ExtraFiles = []*os.File{child} // Becomes descriptor 3.
	p.cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 3}
	if err := p.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() {
		defer close(p.done)
		buf := make([]byte, 4096)
		for {
			n, err := screen.Read(buf)
			p.mu.Lock()
			p.seen.Write(buf[:n])
			p.mu.Unlock()
			if err != nil {
				return // The other side closed.
			}
		}
	}()
	return p
}

// expect waits until text appears on the terminal and returns everything
// before it that no earlier call returned.
func (p *terminal) expect(text string) string {
	p.t.Helper()
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(2 * time.Millisecond) {
		p.mu.Lock()
		fresh := p.seen.String()[p.read:]
		i := strings.Index(fresh, text)
		if i >= 0 {
			p.read += i + len(text)
		}
		p.mu.Unlock()
		if i >= 0 {
			return fresh[:i]
		}
	}
	p.t.Fatalf("%q never appeared. The terminal shows:\n%s\nerrors:\n%s", text, p.all(), p.err.String())
	return ""
}

func (p *terminal) all() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.seen.String()
}

// answer waits for a prompt and types a reply.
func (p *terminal) answer(prompt, reply string) {
	p.t.Helper()
	p.expect(prompt)
	p.send(reply + "\n")
}

func (p *terminal) send(keys string) {
	p.t.Helper()
	if _, err := p.screen.WriteString(keys); err != nil {
		p.t.Fatal(err)
	}
}

// echoes reports whether the terminal currently shows what is typed.
func (p *terminal) echoes() bool {
	p.t.Helper()
	mode, err := unix.IoctlGetTermios(int(p.screen.Fd()), unix.TCGETS)
	if err != nil {
		p.t.Fatal(err)
	}
	return mode.Lflag&unix.ECHO != 0
}

// wait returns the exit code.
func (p *terminal) wait() int {
	p.t.Helper()
	err := p.cmd.Wait()
	<-p.done
	_ = p.screen.Close()
	if exit, ok := errors.AsType[*exec.ExitError](err); ok {
		return exit.ExitCode()
	}
	if err != nil {
		p.t.Fatal(err)
	}
	return 0
}
