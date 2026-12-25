// Package vault reads, checks and changes the encrypted vault.
//
// The remote is not trusted. Anyone who controls it can add, change, remove or
// replay files, so every file carries a secret token that only holders of a
// vault key can know, and the manifest lists the exact content of every other
// file. See docs/THREAT_MODEL.md for what this does and does not cover.
package vault

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/kennethkimachia/keyharbor/internal/crypt"
	"github.com/kennethkimachia/keyharbor/internal/gitx"
	"github.com/kennethkimachia/keyharbor/internal/model"
	"github.com/kennethkimachia/keyharbor/internal/secret"
	"github.com/kennethkimachia/keyharbor/internal/trust"
)

const (
	headerPath   = "keyharbor.json"
	manifestPath = "manifest.age"
	projectDir   = "projects/"
	encryptedExt = ".age"

	formatName   = "keyharbor-vault"
	formatSchema = 1

	kindManifest = "manifest"
	kindProject  = "project"
	kindIdentity = "identity"

	// padTo hides the exact size of a file, which would otherwise hint at how
	// many variables it holds and how long they are.
	padTo = 4096
)

// ErrTampered means the vault holds something KeyHarbor did not write.
var ErrTampered = errors.New("the vault failed its authenticity check: a file was changed, swapped, added or removed by something other than KeyHarbor. Nothing was accepted")

// header is the only plain-text file. It says how to read the rest.
type header struct {
	Schema int    `json:"schema"`
	Format string `json:"format"`
}

// envelope wraps the content of every encrypted file. Kind and VaultID stop a
// file from being passed off as another one. Token proves the writer could
// open the vault, because it only ever exists inside encrypted files.
type envelope struct {
	Schema  int             `json:"schema"`
	Kind    string          `json:"kind"`
	VaultID string          `json:"vault_id"`
	Token   string          `json:"token"`
	Body    json.RawMessage `json:"body"`
}

// manifest describes the whole vault at one moment.
type manifest struct {
	Schema    int         `json:"schema"`
	Revision  uint64      `json:"revision"`
	UpdatedAt time.Time   `json:"updated_at"`
	Keys      []trust.Key `json:"keys"`
	// Projects maps each project ID to the SHA-256 of its encrypted file.
	Projects map[string]string `json:"projects"`
}

// credentials are what a device needs to read and write one vault.
type credentials struct {
	vaultID string
	token   secret.Value
	key     crypt.Identity
}

func newToken() secret.Value {
	var b [32]byte
	_, _ = rand.Read(b[:]) // Never fails; see the crypto/rand docs.
	return secret.New(hex.EncodeToString(b[:]))
}

// checkCode is a short hash of the vault ID and token. It goes on the recovery
// sheet, so that a restore can tell the real vault from a forged one. It is
// 100 bits long and reveals nothing about the token.
func checkCode(vaultID string, token secret.Value) string {
	sum := sha256.Sum256([]byte("keyharbor check code v1\n" + vaultID + "\n" + token.Reveal()))
	return crypt.Group(base32.StdEncoding.EncodeToString(sum[:])[:20], 5)
}

// normalizeCode accepts a check code typed with other spacing or in lower case.
func normalizeCode(code string) string {
	return strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(strings.TrimSpace(code)))
}

// seal wraps, pads and encrypts body for the given keys.
func (c credentials) seal(kind string, body []byte, to []crypt.Recipient) ([]byte, error) {
	data, err := c.wrap(kind, body)
	if err != nil {
		return nil, err
	}
	return crypt.Encrypt(data, to)
}

func (c credentials) wrap(kind string, body []byte) ([]byte, error) {
	data, err := json.Marshal(envelope{formatSchema, kind, c.vaultID, c.token.Reveal(), body})
	if err != nil {
		return nil, errors.New("could not encode the vault data")
	}
	if extra := len(data) % padTo; extra != 0 {
		data = append(data, bytes.Repeat([]byte(" "), padTo-extra)...)
	}
	return data, nil
}

// open decrypts a file and checks that it belongs to this vault.
func (c credentials) open(kind string, ciphertext []byte) ([]byte, error) {
	e, err := unseal(kind, ciphertext, c.key)
	if err != nil {
		return nil, err
	}
	if e.VaultID != c.vaultID || !secret.New(e.Token).Equal(c.token) {
		return nil, ErrTampered
	}
	return e.Body, nil
}

// unseal decrypts a file without checking its token. Only restore uses it
// directly, because it learns the token from the vault and then compares it
// with the check code.
func unseal(kind string, ciphertext []byte, key crypt.Identity) (envelope, error) {
	data, err := crypt.Decrypt(ciphertext, key)
	if err != nil {
		return envelope{}, err
	}
	var e envelope
	if err := model.DecodeStrict(data, formatSchema, &e); err != nil {
		return envelope{}, err
	}
	if e.Kind != kind || !model.ValidID(e.VaultID) || len(e.Token) != 64 {
		return envelope{}, ErrTampered
	}
	return e, nil
}

// projectIDs checks that a commit holds exactly the files a vault may have and
// returns the project IDs. An unknown file is refused, not ignored.
func projectIDs(tree gitx.Tree) ([]string, error) {
	if tree[headerPath] == "" || tree[manifestPath] == "" {
		return nil, errors.New("the remote does not contain a KeyHarbor vault")
	}
	var ids []string
	for path := range tree {
		if path == headerPath || path == manifestPath {
			continue
		}
		id, inDir := strings.CutPrefix(path, projectDir)
		id, hasExt := strings.CutSuffix(id, encryptedExt)
		if !inDir || !hasExt || !model.ValidID(id) {
			return nil, ErrTampered
		}
		ids = append(ids, id)
	}
	return ids, nil
}

func projectPath(id string) string { return projectDir + id + encryptedExt }

func hash(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func encodeHeader() []byte {
	data, _ := json.Marshal(header{formatSchema, formatName}) // Cannot fail for this type.
	return append(data, '\n')
}

func checkHeader(data []byte) error {
	var h header
	if err := model.DecodeStrict(data, formatSchema, &h); err != nil {
		return err
	}
	if h.Format != formatName {
		return errors.New("the remote does not contain a KeyHarbor vault")
	}
	return nil
}

// identityFile is the content of the local key file, inside its envelope.
type identityFile struct {
	Key string `json:"key"`
}

func (c credentials) lock(passphrase secret.Value, workFactor int) ([]byte, error) {
	body, err := json.Marshal(identityFile{c.key.Secret().Reveal()})
	if err != nil {
		return nil, errors.New("could not encode the key file")
	}
	data, err := c.wrap(kindIdentity, body)
	if err != nil {
		return nil, err
	}
	return crypt.EncryptWithPassphrase(data, passphrase, workFactor)
}

func unlock(ciphertext []byte, passphrase secret.Value) (credentials, error) {
	broken := errors.New("the local key file is damaged. Restore this device with your recovery key")
	data, err := crypt.DecryptWithPassphrase(ciphertext, passphrase)
	if errors.Is(err, crypt.ErrDamaged) {
		return credentials{}, broken
	}
	if err != nil {
		return credentials{}, err
	}
	var e envelope
	var f identityFile
	if model.DecodeStrict(data, formatSchema, &e) != nil || e.Kind != kindIdentity || json.Unmarshal(e.Body, &f) != nil {
		return credentials{}, broken
	}
	key, err := crypt.ParseIdentity(secret.New(f.Key))
	if err != nil {
		return credentials{}, broken
	}
	return credentials{e.VaultID, secret.New(e.Token), key}, nil
}

// SameCheckCode compares two check codes, ignoring case, spaces and dashes.
func SameCheckCode(a, b string) bool { return normalizeCode(a) == normalizeCode(b) }
