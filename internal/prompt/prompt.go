// Package prompt asks the user questions on their terminal.
//
// It talks to the terminal directly, not to standard input and output, so
// that a redirect cannot capture a passphrase or the recovery key.
package prompt

import (
	"errors"
	"strings"

	"github.com/kennethkimachia/keyharbor/internal/secret"
)

var (
	// ErrNoTerminal means KeyHarbor was started without a terminal.
	ErrNoTerminal = errors.New("this needs a terminal to ask you a question")
	// ErrTooLong means the terminal may have cut the input short.
	ErrTooLong = errors.New("that is too long to type into a terminal safely, and may have been cut short. Pass it with --stdin instead")
	// ErrMultiline means several lines were pasted into a one-line prompt.
	ErrMultiline = errors.New("that has more than one line, and only the first was read. Pass it with --stdin instead")
	// ErrDeclined means the user said no.
	ErrDeclined = errors.New("cancelled, nothing was changed")
)

// Terminal is how commands talk to the user. Tests replace it.
type Terminal interface {
	// Hidden asks for a line without showing what is typed.
	Hidden(label string) (secret.Value, error)
	// Line asks for a line and shows what is typed.
	Line(label string) (string, error)
	// Private shows text on a separate screen while then runs, and removes it
	// afterwards. It fails, showing nothing, if there is no terminal.
	Private(text secret.Value, then func() error) error
}

// Confirm asks the user to type a specific word. Anything else declines.
func Confirm(t Terminal, question, word string) error {
	answer, err := t.Line(question + " Type " + word + " to continue: ")
	if err != nil {
		return err
	}
	if !strings.EqualFold(strings.TrimSpace(answer), word) {
		return ErrDeclined
	}
	return nil
}
