package prompt

import (
	"io"
	"os"
	"os/signal"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/term"

	"github.com/kennethkimachia/keyharbor/internal/secret"
)

const (
	// These switch to a second screen that has no scrollback, and back.
	enterScreen = "\x1b[?1049h\x1b[2J\x1b[H"
	leaveScreen = "\x1b[2J\x1b[H\x1b[?1049l"

	exitInterrupted = 130
)

// TTY is the user's real terminal.
type TTY struct{}

// Hidden implements Terminal.
func (TTY) Hidden(label string) (secret.Value, error) {
	in, out, err := open()
	if err != nil {
		return secret.Value{}, err
	}
	defer closeAll(in, out)

	fd := int(in.Fd())
	before, err := term.GetState(fd)
	if err != nil {
		return secret.Value{}, ErrNoTerminal
	}
	// Without this, Ctrl-C would leave the terminal hiding everything typed.
	defer onInterrupt(func() {
		_ = term.Restore(fd, before)
		_, _ = io.WriteString(out, "\n")
	})()

	_, _ = io.WriteString(out, label)
	line, err := term.ReadPassword(fd)
	_, _ = io.WriteString(out, "\n")
	if err != nil {
		return secret.Value{}, ErrNoTerminal
	}
	if len(line) >= maxLine {
		discardInput(fd)
		return secret.Value{}, ErrTooLong
	}
	// The rest of a multiline paste would otherwise go to the next prompt or
	// to the shell, where it would be shown and saved in the history.
	time.Sleep(pasteDelay)
	if inputWaiting(fd) {
		discardInput(fd)
		return secret.Value{}, ErrMultiline
	}
	return secret.New(string(line)), nil
}

const pasteDelay = 30 * time.Millisecond

// Line implements Terminal.
func (TTY) Line(label string) (string, error) {
	in, out, err := open()
	if err != nil {
		return "", err
	}
	defer closeAll(in, out)
	_, _ = io.WriteString(out, label)

	// Read one byte at a time so nothing meant for a later prompt is lost.
	var line strings.Builder
	var b [1]byte
	for {
		n, err := in.Read(b[:])
		if err != nil || n == 0 {
			return "", ErrDeclined
		}
		if b[0] == '\n' {
			return strings.TrimSuffix(line.String(), "\r"), nil
		}
		line.WriteByte(b[0])
	}
}

// Private implements Terminal.
func (TTY) Private(text secret.Value, then func() error) error {
	in, out, err := open()
	if err != nil {
		return err
	}
	defer closeAll(in, out)

	leave := func() { _, _ = io.WriteString(out, leaveScreen) }
	defer onInterrupt(leave)()
	defer leave()
	_, _ = io.WriteString(out, enterScreen+text.Reveal())
	return then()
}

func open() (in, out *os.File, err error) {
	in, out, err = openTerminal()
	if err != nil {
		return nil, nil, ErrNoTerminal
	}
	if !term.IsTerminal(int(in.Fd())) {
		closeAll(in, out)
		return nil, nil, ErrNoTerminal
	}
	return in, out, nil
}

func closeAll(in, out *os.File) {
	_ = in.Close()
	if out != in {
		_ = out.Close()
	}
}

// interrupts holds the cleanup work for every open prompt. Prompts nest: the
// recovery key screen contains hidden prompts, and Ctrl-C must undo both.
var interrupts struct {
	sync.Mutex
	cleanups []func()
}

// onInterrupt runs cleanup and exits if the user presses Ctrl-C. Call the
// returned function to stop watching. Calls must be undone in reverse order.
func onInterrupt(cleanup func()) (stop func()) {
	interrupts.Lock()
	interrupts.cleanups = append(interrupts.cleanups, cleanup)
	interrupts.Unlock()

	signals := make(chan os.Signal, 1)
	done := make(chan struct{})
	signal.Notify(signals, interruptSignals...)
	go func() {
		select {
		case <-signals:
			interrupts.Lock() // Held until exit, so cleanup runs once.
			for _, undo := range slices.Backward(interrupts.cleanups) {
				undo()
			}
			os.Exit(exitInterrupted)
		case <-done:
		}
	}()
	return func() {
		interrupts.Lock()
		interrupts.cleanups = interrupts.cleanups[:len(interrupts.cleanups)-1]
		interrupts.Unlock()
		signal.Stop(signals)
		close(done)
	}
}
