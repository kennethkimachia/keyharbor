// Package interrupt runs cleanup work when the user presses Ctrl-C.
package interrupt

import (
	"os"
	"os/signal"
	"slices"
	"sync"
)

// ExitCode is what a shell reports for a program stopped with Ctrl-C.
const ExitCode = 130

// registered holds the cleanup work of every caller. Calls nest: a prompt that
// must turn the terminal's echo back on can run while setup has a temporary
// directory to remove, and Ctrl-C must do both.
var registered struct {
	sync.Mutex
	cleanups []func()
}

// Do arranges for cleanup to run if the program is interrupted, after which it
// exits. Call undo when the work is over, in reverse order of the calls to Do.
func Do(cleanup func()) (undo func()) {
	registered.Lock()
	registered.cleanups = append(registered.cleanups, cleanup)
	registered.Unlock()

	received := make(chan os.Signal, 1)
	done := make(chan struct{})
	signal.Notify(received, signals...)
	go func() {
		select {
		case <-received:
			registered.Lock() // Held until exit, so each cleanup runs once.
			for _, clean := range slices.Backward(registered.cleanups) {
				clean()
			}
			os.Exit(ExitCode)
		case <-done:
		}
	}()
	return func() {
		registered.Lock()
		registered.cleanups = registered.cleanups[:len(registered.cleanups)-1]
		registered.Unlock()
		signal.Stop(received)
		close(done)
	}
}
