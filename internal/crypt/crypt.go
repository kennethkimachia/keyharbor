// Package crypt is a thin wrapper around filippo.io/age.
//
// It narrows age to the two uses KeyHarbor needs: post-quantum hybrid keys for
// vault files, and a passphrase for the local key file. It contains no
// cryptography of its own. Its errors never include keys or plaintext.
package crypt

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"

	"filippo.io/age"

	"github.com/kennethkimachia/keyharbor/internal/secret"
)

// MaxPlaintext bounds how much a single file may decrypt to. Vault files come
// from an untrusted remote, so their size is not taken on faith.
const MaxPlaintext = 16 << 20

// DefaultWorkFactor is the scrypt cost (as a power of two) for the local key
// file. It matches age's default: about a second and 256 MB per attempt.
const DefaultWorkFactor = 18

var (
	// ErrWrongKey means the file was not encrypted to the key that was used.
	ErrWrongKey = errors.New("this key cannot open the file")
	// ErrWrongPassphrase means the passphrase does not open the file.
	ErrWrongPassphrase = errors.New("wrong passphrase")
	// ErrDamaged means the file is not valid age data or was altered.
	ErrDamaged = errors.New("the file is damaged or was altered")
	// ErrBadIdentity means a private key is malformed or of an old type.
	ErrBadIdentity = errors.New("not a valid key: expected text starting with AGE-SECRET-KEY-PQ-1")
	// ErrBadRecipient means a public key is malformed or of an old type.
	ErrBadRecipient = errors.New("not a valid post-quantum public key")
)

// Identity is a private key. It never prints its content.
type Identity struct {
	key *age.HybridIdentity
}

// Format implements fmt.Formatter. age's own type prints the private key.
func (Identity) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, secret.Hidden) }

// GenerateIdentity creates a new private key.
func GenerateIdentity() (Identity, error) {
	key, err := age.GenerateHybridIdentity()
	if err != nil {
		return Identity{}, errors.New("could not generate a key")
	}
	return Identity{key}, nil
}

// ParseIdentity reads a private key. Older, non-post-quantum keys are refused.
func ParseIdentity(text secret.Value) (Identity, error) {
	key, err := age.ParseHybridIdentity(strings.TrimSpace(text.Reveal()))
	if err != nil {
		// The library's error can quote part of the key, so it is dropped.
		return Identity{}, ErrBadIdentity
	}
	return Identity{key}, nil
}

// Secret returns the text form of the private key.
func (i Identity) Secret() secret.Value { return secret.New(i.key.String()) }

// Recipient returns the matching public key.
func (i Identity) Recipient() Recipient {
	r := i.key.Recipient()
	return Recipient{key: r, text: r.String()}
}

// Recipient is a public key.
type Recipient struct {
	key  *age.HybridRecipient
	text string
}

// ParseRecipient reads a public key. Older, non-post-quantum keys are refused.
func ParseRecipient(text string) (Recipient, error) {
	key, err := age.ParseHybridRecipient(text)
	if err != nil {
		return Recipient{}, ErrBadRecipient
	}
	return Recipient{key: key, text: key.String()}, nil
}

// String returns the text form of the public key, about 2,000 characters.
func (r Recipient) String() string { return r.text }

// Fingerprint returns a short form for people to compare: the first 128 bits
// of the SHA-256 hash of the public key.
func (r Recipient) Fingerprint() string {
	sum := sha256.Sum256([]byte(r.text))
	return Group(hex.EncodeToString(sum[:16]), 4)
}

// Group splits s into dash-separated blocks so it is easier to read aloud.
func Group(s string, size int) string {
	var blocks []string
	for len(s) > size {
		blocks = append(blocks, s[:size])
		s = s[size:]
	}
	return strings.Join(append(blocks, s), "-")
}

// Encrypt encrypts plaintext so that any one of the recipients can open it.
func Encrypt(plaintext []byte, recipients []Recipient) ([]byte, error) {
	if len(recipients) == 0 {
		return nil, errors.New("refusing to encrypt to nobody")
	}
	keys := make([]age.Recipient, len(recipients))
	for i, r := range recipients {
		if r.key == nil {
			return nil, ErrBadRecipient
		}
		keys[i] = r.key
	}
	return encrypt(plaintext, keys...)
}

// Decrypt opens a file with a private key.
func Decrypt(ciphertext []byte, id Identity) ([]byte, error) {
	return decrypt(ciphertext, id.key, ErrWrongKey)
}

// EncryptWithPassphrase protects plaintext with a passphrase.
func EncryptWithPassphrase(plaintext []byte, passphrase secret.Value, workFactor int) ([]byte, error) {
	r, err := age.NewScryptRecipient(passphrase.Reveal())
	if err != nil {
		return nil, errors.New("the passphrase cannot be empty")
	}
	r.SetWorkFactor(workFactor)
	return encrypt(plaintext, r)
}

// DecryptWithPassphrase opens a file made by EncryptWithPassphrase.
func DecryptWithPassphrase(ciphertext []byte, passphrase secret.Value) ([]byte, error) {
	id, err := age.NewScryptIdentity(passphrase.Reveal())
	if err != nil {
		return nil, ErrWrongPassphrase
	}
	return decrypt(ciphertext, id, ErrWrongPassphrase)
}

func encrypt(plaintext []byte, recipients ...age.Recipient) ([]byte, error) {
	var out bytes.Buffer
	w, err := age.Encrypt(&out, recipients...)
	if err != nil {
		return nil, errors.New("encryption failed")
	}
	if _, err := w.Write(plaintext); err != nil {
		return nil, errors.New("encryption failed")
	}
	if err := w.Close(); err != nil {
		return nil, errors.New("encryption failed")
	}
	return out.Bytes(), nil
}

func decrypt(ciphertext []byte, id age.Identity, noMatch error) ([]byte, error) {
	r, err := age.Decrypt(bytes.NewReader(ciphertext), id)
	if err != nil {
		if _, ok := errors.AsType[*age.NoIdentityMatchError](err); ok {
			return nil, noMatch
		}
		return nil, ErrDamaged
	}
	plaintext, err := io.ReadAll(io.LimitReader(r, MaxPlaintext+1))
	if err != nil {
		return nil, ErrDamaged
	}
	if len(plaintext) > MaxPlaintext {
		return nil, fmt.Errorf("the file is larger than the %d MB limit", MaxPlaintext>>20)
	}
	return plaintext, nil
}
