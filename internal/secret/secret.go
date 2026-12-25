// Package secret holds a string type that refuses to print itself.
//
// It guards against accidents such as logging a struct or wrapping a value in
// an error. It does not protect memory: Go may copy strings, and nothing here
// claims to wipe them.
package secret

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
)

// Hidden is what a Value prints as, whichever way it is formatted.
const Hidden = "[hidden]"

// ErrMarshal is returned when a Value is encoded by accident. Code that must
// store a secret has to call Reveal, which is easy to search for in review.
var ErrMarshal = errors.New("secret: refusing to encode a hidden value")

// Value is a secret string. The zero Value is an empty secret.
//
// The content sits behind a pointer because fmt does not call methods on
// unexported struct fields. Without it, printing a struct that holds a Value
// in such a field would print the secret.
type Value struct {
	content *string
}

// New wraps s.
func New(s string) Value {
	return Value{content: &s}
}

// Reveal returns the secret itself.
func (v Value) Reveal() string {
	if v.content == nil {
		return ""
	}
	return *v.content
}

// Empty reports whether the secret has no content.
func (v Value) Empty() bool { return v.Reveal() == "" }

// Equal compares two secrets without leaking where they differ.
func (v Value) Equal(other Value) bool {
	return subtle.ConstantTimeCompare([]byte(v.Reveal()), []byte(other.Reveal())) == 1
}

// String implements fmt.Stringer.
func (v Value) String() string { return Hidden }

// Format implements fmt.Formatter, which covers every verb, including %#v, %q
// and %x.
func (v Value) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, Hidden) }

// MarshalText implements encoding.TextMarshaler by failing, which also covers
// map keys and most third-party encoders.
func (v Value) MarshalText() ([]byte, error) { return nil, ErrMarshal }

// MarshalJSON implements json.Marshaler by failing. An error is better than
// writing "[hidden]", which would silently destroy the stored secret.
func (v Value) MarshalJSON() ([]byte, error) { return nil, ErrMarshal }
