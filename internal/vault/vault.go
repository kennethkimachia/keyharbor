package vault

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/kennethkimachia/keyharbor/internal/crypt"
	"github.com/kennethkimachia/keyharbor/internal/gitx"
	"github.com/kennethkimachia/keyharbor/internal/local"
	"github.com/kennethkimachia/keyharbor/internal/model"
	"github.com/kennethkimachia/keyharbor/internal/secret"
	"github.com/kennethkimachia/keyharbor/internal/trust"
)

var (
	// ErrDiverged means the remote's history no longer contains the commit
	// this device last accepted.
	ErrDiverged = errors.New("the remote's history was rewritten: it no longer contains the last version this device accepted. Nothing was changed. Find out who changed the vault repository before you continue")
	// ErrRolledBack means the remote offers an older version of the vault.
	ErrRolledBack = errors.New("the remote is offering an older version of the vault than this device has already seen. Nothing was changed. Find out who changed the vault repository before you continue")
	// ErrLockedOut means the vault is no longer encrypted to this device.
	ErrLockedOut = errors.New("this device can no longer open the vault. A restore on another machine may have removed it. If that was not you, find out who changed the vault repository")
	// ErrUntrusted means the user did not accept a change to the vault's keys.
	ErrUntrusted = errors.New("the vault's keys do not match the ones this device trusts. Nothing was accepted")
	// ErrDamagedClone means the local copy does not match the pinned state.
	ErrDamagedClone = errors.New("the local vault copy does not match what this device last accepted. Run 'keyharbor sync', and 'keyharbor doctor' if that does not help")
)

// Vault is an unlocked vault on a device that is already set up.
type Vault struct {
	home    local.Home
	state   *local.State
	creds   credentials
	now     func() time.Time
	current *Snapshot
}

// Unlock opens the local key file with the user's passphrase.
func Unlock(home local.Home, passphrase secret.Value, now func() time.Time) (*Vault, error) {
	state, err := home.LoadState()
	if err != nil {
		return nil, err
	}
	sealed, err := home.LoadIdentity()
	if err != nil {
		return nil, err
	}
	creds, err := unlock(sealed, passphrase)
	if err != nil {
		return nil, err
	}
	if creds.vaultID != state.VaultID {
		return nil, errors.New("the local key file belongs to a different vault")
	}
	return &Vault{home: home, state: state, creds: creds, now: now}, nil
}

// Self returns this device's entry in the pinned list of keys.
func (v *Vault) Self() trust.Key {
	mine := v.creds.key.Recipient().String()
	i := slices.IndexFunc(v.state.Trusted, func(k trust.Key) bool { return k.Recipient == mine })
	if i < 0 {
		return trust.Key{Role: trust.Device, Name: "(unlisted)", Recipient: mine}
	}
	return v.state.Trusted[i]
}

// Remote returns the address of the vault repository.
func (v *Vault) Remote() string { return v.state.Remote }

// CheckCode returns the code that belongs on the recovery sheet.
func (v *Vault) CheckCode() string { return checkCode(v.creds.vaultID, v.creds.token) }

// Load returns the last accepted version from the local clone, offline.
func (v *Vault) Load(ctx context.Context) (*Snapshot, error) {
	repo, err := gitx.Open(v.home.Repo())
	if err != nil {
		return nil, err
	}
	if !repo.Has(ctx, v.state.Commit) {
		return nil, ErrDamagedClone
	}
	s, err := loadSnapshot(ctx, repo, v.state.Commit, v.creds)
	if err != nil {
		return nil, err
	}
	if !trust.Compare(v.state.Trusted, s.manifest.Keys).Empty() || s.manifest.Revision != v.state.Revision {
		return nil, ErrDamagedClone
	}
	return s, nil
}

// Pulled describes what a pull brought in. It never contains values.
type Pulled struct {
	UpToDate bool
	Projects []model.ProjectChange
	Keys     trust.Change
}

// Pull downloads the newest version, checks it, and makes it current. If the
// vault's keys changed, approve decides whether to trust them; until it
// returns nil, nothing is accepted and nothing will be encrypted to them.
func (v *Vault) Pull(ctx context.Context, approve func(trust.Change) error) (*Pulled, error) {
	repo, err := v.repo(ctx)
	if err != nil {
		return nil, err
	}
	incoming, err := repo.Fetch(ctx)
	if err != nil {
		return nil, err
	}
	if incoming == v.state.Commit {
		if v.current, err = v.Load(ctx); err != nil {
			return nil, err
		}
		return &Pulled{UpToDate: true}, nil
	}
	if err := v.checkHistory(ctx, repo, incoming); err != nil {
		return nil, err
	}

	before, err := v.Load(ctx)
	if err != nil {
		return nil, err
	}
	after, err := loadSnapshot(ctx, repo, incoming, v.creds)
	if errors.Is(err, crypt.ErrWrongKey) {
		return nil, ErrLockedOut
	}
	if err != nil {
		return nil, err
	}
	if after.manifest.Revision <= v.state.Revision {
		return nil, ErrRolledBack
	}
	keys := trust.Compare(v.state.Trusted, after.manifest.Keys)
	if !keys.Empty() {
		if err := approve(keys); err != nil {
			return nil, err
		}
	}
	if err := v.accept(ctx, repo, after); err != nil {
		return nil, err
	}
	return &Pulled{Projects: diff(before, after), Keys: keys}, nil
}

// repo opens the local clone, or starts a new one if it was deleted.
func (v *Vault) repo(ctx context.Context) (*gitx.Repo, error) {
	if _, err := os.Lstat(v.home.Repo()); errors.Is(err, os.ErrNotExist) {
		return gitx.Init(ctx, v.home.Repo(), v.state.Remote)
	}
	return gitx.Open(v.home.Repo())
}

// checkHistory makes sure incoming builds on the last accepted commit.
func (v *Vault) checkHistory(ctx context.Context, repo *gitx.Repo, incoming string) error {
	if !repo.Has(ctx, v.state.Commit) {
		return ErrDiverged
	}
	if ok, err := repo.IsAncestor(ctx, v.state.Commit, incoming); err != nil {
		return err
	} else if !ok {
		if older, err := repo.IsAncestor(ctx, incoming, v.state.Commit); err == nil && older {
			return ErrRolledBack
		}
		return ErrDiverged
	}
	if len(v.state.Signers) == 0 {
		return nil
	}
	if err := local.WriteFile(v.home.SignersFile(), gitx.SignersFile(v.state.Signers)); err != nil {
		return err
	}
	return repo.VerifySignatures(ctx, v.state.Commit, incoming, v.home.SignersFile(), v.state.Signers)
}

func (v *Vault) accept(ctx context.Context, repo *gitx.Repo, s *Snapshot) error {
	if err := repo.Accept(ctx, s.commit); err != nil {
		return err
	}
	v.state.Commit, v.state.Revision, v.state.Trusted = s.commit, s.manifest.Revision, s.manifest.Keys
	v.state.AcceptedAt = v.now().UTC()
	if err := v.home.SaveState(v.state); err != nil {
		return err
	}
	v.current = s
	return nil
}

func diff(before, after *Snapshot) []model.ProjectChange {
	var changes []model.ProjectChange
	for _, p := range after.Projects() {
		if c := model.Diff(before.projects[p.ID], p); c.Kind != model.Unchanged {
			changes = append(changes, c)
		}
	}
	for _, p := range before.Projects() {
		if after.projects[p.ID] == nil {
			changes = append(changes, model.Diff(p, nil))
		}
	}
	return changes
}

// Current returns the version the last Pull made current.
func (v *Vault) Current() *Snapshot { return v.current }

// Save encrypts a changed or new project to the pinned keys and pushes it.
// Call Pull first. If the remote refuses the push, nothing changes locally.
func (v *Vault) Save(ctx context.Context, p *model.Project) error {
	if v.current == nil {
		return errors.New("internal error: Save without Pull")
	}
	repo, err := v.repo(ctx)
	if err != nil {
		return err
	}
	now := v.now().UTC()
	p.UpdatedAt = now
	after, err := v.current.write(ctx, repo, v.creds, next{v.state.Trusted, []*model.Project{p}, now, v.state.SigningKey})
	if err != nil {
		return err
	}
	if err := repo.Push(ctx, after.commit); errors.Is(err, gitx.ErrUnconfirmed) {
		return fmt.Errorf("%w. Run 'keyharbor sync' to find out", err)
	} else if err != nil {
		return err
	}
	return v.accept(ctx, repo, after)
}

// SignWith signs future commits with an SSH key, and from now on only accepts
// commits signed by a trusted key.
func (v *Vault) SignWith(path string) error {
	signer, key, err := signing(path)
	if err != nil {
		return err
	}
	v.state.SigningKey = key
	return v.trustSigner(signer)
}

// TrustSigner accepts commits signed by the SSH public key in a file.
func (v *Vault) TrustSigner(path string) (fingerprint string, err error) {
	if v.state.SigningKey == "" {
		return "", errors.New("turn on signing for this device first, with --signing-key")
	}
	signer, err := gitx.ReadSigner(path)
	if err != nil {
		return "", err
	}
	if fingerprint, err = gitx.SignerFingerprint(signer); err != nil {
		return "", err
	}
	return fingerprint, v.trustSigner(signer)
}

func (v *Vault) trustSigner(signer string) error {
	if !slices.Contains(v.state.Signers, signer) {
		v.state.Signers = append(v.state.Signers, signer)
	}
	return v.home.SaveState(v.state)
}

// signing reads the public half of an SSH key and works out which path Git
// should sign with: the private key file if there is one, or else the public
// key, which makes ssh-keygen ask the SSH agent.
func signing(path string) (signer, key string, err error) {
	if signer, err = gitx.ReadSigner(path); err != nil {
		return "", "", fmt.Errorf("signing key: %w", err)
	}
	if key, err = filepath.Abs(path); err != nil {
		return "", "", err
	}
	if private := strings.TrimSuffix(key, ".pub"); private != key {
		if _, err := os.Lstat(private); err == nil {
			key = private
		}
	}
	return signer, key, nil
}

// Status says how the local copy compares with the remote.
type Status int

// What CompareRemote can find.
const (
	UpToDate Status = iota
	Behind
)

// CompareRemote checks the remote's history against the last accepted commit
// without accepting anything. It needs no passphrase.
func CompareRemote(ctx context.Context, home local.Home) (Status, error) {
	state, err := home.LoadState()
	if err != nil {
		return 0, err
	}
	repo, err := gitx.Open(home.Repo())
	if err != nil {
		return 0, err
	}
	if !repo.Has(ctx, state.Commit) {
		return 0, ErrDamagedClone
	}
	if err := repo.Check(ctx); err != nil {
		return 0, err
	}
	incoming, err := repo.Fetch(ctx)
	if err != nil {
		return 0, err
	}
	if incoming == state.Commit {
		return UpToDate, nil
	}
	return Behind, (&Vault{home: home, state: state}).checkHistory(ctx, repo, incoming)
}
