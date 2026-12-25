package local

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/kennethkimachia/keyharbor/internal/model"
	"github.com/kennethkimachia/keyharbor/internal/trust"
)

// HomeVariable overrides where KeyHarbor keeps its local files.
const HomeVariable = "KEYHARBOR_HOME"

const stateSchema = 1

var (
	// ErrNotSetUp means there is no KeyHarbor data on this device.
	ErrNotSetUp = errors.New("KeyHarbor is not set up on this device. Run 'keyharbor init' for a new vault, or 'keyharbor restore' for an existing one")
	// ErrAlreadySetUp means setup would overwrite an existing device key.
	ErrAlreadySetUp = errors.New("KeyHarbor is already set up on this device")
)

// State is what this device remembers outside the vault. None of it is secret,
// but all of it is trusted, so it must never be taken from the vault without
// the user's agreement.
type State struct {
	Schema  int    `json:"schema"`
	VaultID string `json:"vault_id"`
	Remote  string `json:"remote"`
	// Commit is the last vault commit this device accepted.
	Commit string `json:"commit"`
	// Revision is the manifest revision at Commit. It only goes up.
	Revision uint64 `json:"revision"`
	// Trusted is the pinned list of keys the vault may be encrypted to.
	Trusted []trust.Key `json:"trusted"`
	// SigningKey is the path of an SSH public key used to sign commits.
	SigningKey string `json:"signing_key,omitempty"`
	// Signers are the SSH public keys whose commits are accepted. If it is
	// empty, signatures are not required.
	Signers []string `json:"signers,omitempty"`

	AcceptedAt time.Time `json:"accepted_at"`
}

// Home is the directory that holds KeyHarbor's local files.
type Home struct{ dir string }

// Locate returns the local directory without creating it. getenv is usually
// os.Getenv.
func Locate(getenv func(string) string) (Home, error) {
	if dir := getenv(HomeVariable); dir != "" {
		if !filepath.IsAbs(dir) {
			return Home{}, fmt.Errorf("%s must be an absolute path", HomeVariable)
		}
		return Home{filepath.Clean(dir)}, nil
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return Home{}, errors.New("could not find your configuration directory")
	}
	return Home{filepath.Join(base, "keyharbor")}, nil
}

// Dir returns the directory itself.
func (h Home) Dir() string { return h.dir }

// Repo returns the path of the local vault clone.
func (h Home) Repo() string { return filepath.Join(h.dir, "vault.git") }

// IdentityFile returns the path of the passphrase-protected key file.
func (h Home) IdentityFile() string { return filepath.Join(h.dir, "identity.age") }

// StateFile returns the path of the pinned state.
func (h Home) StateFile() string { return filepath.Join(h.dir, "state.json") }

// SignersFile returns the path of the file Git reads trusted signers from.
func (h Home) SignersFile() string { return filepath.Join(h.dir, "allowed_signers") }

// Exists reports whether KeyHarbor is set up here.
func (h Home) Exists() bool {
	_, err := os.Lstat(h.dir)
	return err == nil
}

// CheckLocation refuses a directory inside a Git repository, so that key files
// and vault data cannot be committed to a project by accident.
func (h Home) CheckLocation() error {
	if root := GitWorkTree(h.dir); root != "" {
		return fmt.Errorf("%s is inside the Git repository %s. Set %s to a directory outside any repository", h.dir, root, HomeVariable)
	}
	return nil
}

// Stage creates an empty private directory next to the final one. Setup fills
// it, then calls Commit, so a failed setup leaves nothing half-finished.
func (h Home) Stage() (Home, error) {
	if h.Exists() {
		return Home{}, ErrAlreadySetUp
	}
	if err := h.CheckLocation(); err != nil {
		return Home{}, err
	}
	parent := filepath.Dir(h.dir)
	if err := os.MkdirAll(parent, privateDir); err != nil {
		return Home{}, err
	}
	dir, err := os.MkdirTemp(parent, filepath.Base(h.dir)+".setup-") // Created with mode 0700.
	if err != nil {
		return Home{}, err
	}
	return Home{dir}, nil
}

// Commit moves a staged directory into place. It never replaces an existing
// one.
func (h Home) Commit(staged Home) error {
	if h.Exists() {
		return ErrAlreadySetUp
	}
	if err := os.Rename(staged.dir, h.dir); err != nil {
		return err
	}
	syncDir(filepath.Dir(h.dir))
	return nil
}

// Discard removes a staged directory.
func (h Home) Discard() { _ = os.RemoveAll(h.dir) }

// LoadState reads the pinned state.
func (h Home) LoadState() (*State, error) {
	if !h.Exists() {
		return nil, ErrNotSetUp
	}
	data, err := readPrivate(h.StateFile())
	if err != nil {
		return nil, err
	}
	var s State
	if err := model.DecodeStrict(data, stateSchema, &s); err != nil {
		return nil, fmt.Errorf("%s: %w", h.StateFile(), err)
	}
	if err := trust.Validate(s.Trusted); err != nil {
		return nil, fmt.Errorf("%s: %w", h.StateFile(), err)
	}
	return &s, nil
}

// SaveState writes the pinned state.
func (h Home) SaveState(s *State) error {
	s.Schema = stateSchema
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return WriteFile(h.StateFile(), append(data, '\n'))
}

// LoadIdentity reads the encrypted key file.
func (h Home) LoadIdentity() ([]byte, error) {
	if !h.Exists() {
		return nil, ErrNotSetUp
	}
	return readPrivate(h.IdentityFile())
}
