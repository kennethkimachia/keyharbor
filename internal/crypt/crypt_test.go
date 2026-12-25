package crypt

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"

	"filippo.io/age"

	"github.com/kennethkimachia/keyharbor/internal/secret"
)

// testWorkFactor keeps tests fast. The real one costs 256 MB per attempt.
const testWorkFactor = 4

var plaintext = []byte("FAKE_paystack_key_123")

func newIdentity(t *testing.T) Identity {
	t.Helper()
	id, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestEveryRecipientCanDecrypt(t *testing.T) {
	a, b, stranger := newIdentity(t), newIdentity(t), newIdentity(t)
	sealed, err := Encrypt(plaintext, []Recipient{a.Recipient(), b.Recipient()})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed, plaintext) {
		t.Fatal("the ciphertext contains the plaintext")
	}
	for name, id := range map[string]Identity{"first": a, "second": b} {
		if got, err := Decrypt(sealed, id); err != nil || !bytes.Equal(got, plaintext) {
			t.Errorf("%s recipient could not decrypt: %v", name, err)
		}
	}
	if _, err := Decrypt(sealed, stranger); !errors.Is(err, ErrWrongKey) {
		t.Errorf("stranger got %v, want ErrWrongKey", err)
	}
}

func TestEncryptNeedsARecipient(t *testing.T) {
	if _, err := Encrypt(plaintext, nil); err == nil {
		t.Error("want an error with no recipients")
	}
	if _, err := Encrypt(plaintext, []Recipient{{}}); err == nil {
		t.Error("want an error with an empty recipient")
	}
}

func TestDamagedFilesAreRejected(t *testing.T) {
	id := newIdentity(t)
	sealed, err := Encrypt(plaintext, []Recipient{id.Recipient()})
	if err != nil {
		t.Fatal(err)
	}
	flip := func(i int) []byte {
		c := bytes.Clone(sealed)
		c[i] ^= 1
		return c
	}
	for name, data := range map[string][]byte{
		"empty":             {},
		"not age":           []byte("hello"),
		"cut short":         sealed[:len(sealed)-1],
		"last byte changed": flip(len(sealed) - 1),
		"header changed":    flip(100),
		"extra data":        append(bytes.Clone(sealed), 'x'),
	} {
		got, err := Decrypt(data, id)
		if err == nil || got != nil {
			t.Errorf("%s: want an error and no plaintext", name)
		}
	}
}

func TestPassphraseRoundTrip(t *testing.T) {
	pass := secret.New("FAKE correct horse")
	sealed, err := EncryptWithPassphrase(plaintext, pass, testWorkFactor)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := DecryptWithPassphrase(sealed, pass); err != nil || !bytes.Equal(got, plaintext) {
		t.Errorf("round trip failed: %v", err)
	}
	for _, wrong := range []string{"", "FAKE correct hors", "FAKE correct horse "} {
		if _, err := DecryptWithPassphrase(sealed, secret.New(wrong)); !errors.Is(err, ErrWrongPassphrase) {
			t.Errorf("wrong passphrase gave %v, want ErrWrongPassphrase", err)
		}
	}
	if _, err := EncryptWithPassphrase(plaintext, secret.Value{}, testWorkFactor); err == nil {
		t.Error("an empty passphrase was accepted")
	}
}

func TestOldKeyTypesAreRefused(t *testing.T) {
	//lint:ignore SA1019 The point of the test is that the deprecated type is refused.
	old, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseIdentity(secret.New(old.String())); !errors.Is(err, ErrBadIdentity) {
		t.Errorf("old private key: got %v", err)
	}
	if _, err := ParseRecipient(old.Recipient().String()); !errors.Is(err, ErrBadRecipient) {
		t.Errorf("old public key: got %v", err)
	}
}

func TestIdentityTextRoundTripAndPrinting(t *testing.T) {
	id := newIdentity(t)
	text := id.Secret()

	again, err := ParseIdentity(secret.New("  " + text.Reveal() + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	if again.Recipient().String() != id.Recipient().String() {
		t.Error("parsing the text form gave a different key")
	}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
		if strings.Contains(fmt.Sprintf(verb, id), "AGE-SECRET") {
			t.Errorf("%s prints the private key", verb)
		}
	}

	damaged := strings.Replace(text.Reveal(), "1", "1B", 1)
	if _, err := ParseIdentity(secret.New(damaged)); err == nil || strings.Contains(err.Error(), damaged[20:30]) {
		t.Errorf("a mistyped key gave %v", err)
	}
}

func TestFingerprint(t *testing.T) {
	id := newIdentity(t)
	r, err := ParseRecipient(id.Recipient().String())
	if err != nil {
		t.Fatal(err)
	}
	print := r.Fingerprint()
	if print != id.Recipient().Fingerprint() {
		t.Error("the same key gave two fingerprints")
	}
	if len(print) != 39 || strings.Count(print, "-") != 7 {
		t.Errorf("unexpected fingerprint shape %q", print)
	}
	if print == newIdentity(t).Recipient().Fingerprint() {
		t.Error("two keys share a fingerprint")
	}
}
