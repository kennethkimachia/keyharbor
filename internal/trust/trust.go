// Package trust describes who a vault is encrypted to and how that compares
// with the list this device has pinned.
package trust

import (
	"errors"
	"slices"
	"time"

	"github.com/kennethkimachia/keyharbor/internal/crypt"
)

// Role says what a key is for.
type Role string

// The two kinds of key a vault is encrypted to.
const (
	Device   Role = "device"
	Recovery Role = "recovery"
)

// Key is one public key that can open the vault.
type Key struct {
	Role      Role      `json:"role"`
	Name      string    `json:"name"`
	Recipient string    `json:"recipient"`
	AddedAt   time.Time `json:"added_at"`
}

// Fingerprint returns the short form shown to the user.
func (k Key) Fingerprint() string {
	r, err := crypt.ParseRecipient(k.Recipient)
	if err != nil {
		return "(unreadable key)"
	}
	return r.Fingerprint()
}

func (k Key) same(other Key) bool {
	return k.Role == other.Role && k.Name == other.Name && k.Recipient == other.Recipient
}

// Change is the difference between the pinned list and the vault's list. A
// renamed key counts as removed and added, so the user sees both.
type Change struct {
	Added   []Key
	Removed []Key
}

// Empty reports whether nothing differs.
func (c Change) Empty() bool { return len(c.Added) == 0 && len(c.Removed) == 0 }

// Compare returns how the offered list differs from the pinned one.
func Compare(pinned, offered []Key) Change {
	return Change{Added: missingFrom(pinned, offered), Removed: missingFrom(offered, pinned)}
}

func missingFrom(list, candidates []Key) []Key {
	var out []Key
	for _, k := range candidates {
		if !slices.ContainsFunc(list, k.same) {
			out = append(out, k)
		}
	}
	return out
}

// ErrInvalid means a key list breaks the rules in Validate.
var ErrInvalid = errors.New("the vault's list of keys is not valid")

// Validate checks that the list has at least one device, exactly one recovery
// key, and no malformed or repeated keys.
func Validate(keys []Key) error {
	seen := map[string]bool{}
	var devices, recoveries int
	for _, k := range keys {
		if _, err := crypt.ParseRecipient(k.Recipient); err != nil || seen[k.Recipient] || k.Name == "" {
			return ErrInvalid
		}
		seen[k.Recipient] = true
		switch k.Role {
		case Device:
			devices++
		case Recovery:
			recoveries++
		default:
			return ErrInvalid
		}
	}
	if devices == 0 || recoveries != 1 {
		return ErrInvalid
	}
	return nil
}

// Recipients returns the keys in the form crypt.Encrypt needs.
func Recipients(keys []Key) ([]crypt.Recipient, error) {
	if err := Validate(keys); err != nil {
		return nil, err
	}
	out := make([]crypt.Recipient, 0, len(keys))
	for _, k := range keys {
		r, err := crypt.ParseRecipient(k.Recipient)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}
