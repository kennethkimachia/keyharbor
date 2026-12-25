//go:build unix

package cli

import (
	"errors"
	"syscall"
)

// execute replaces this process with the command. The command keeps the same
// process ID and terminal, so signals and the exit code need no forwarding,
// and the memory that held the decrypted vault is released.
func execute(path string, args, env []string) error {
	err := syscall.Exec(path, args, env)
	// Only reached on failure. The error is dropped because it adds nothing.
	if errors.Is(err, syscall.E2BIG) {
		return &exitError{exitCannotRun, errors.New("the variables and arguments are too large for the system")}
	}
	return &exitError{exitCannotRun, errors.New("the command could not be started")}
}
