package vault

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/kennethkimachia/keyharbor/internal/crypt"
	"github.com/kennethkimachia/keyharbor/internal/gitx"
	"github.com/kennethkimachia/keyharbor/internal/interrupt"
	"github.com/kennethkimachia/keyharbor/internal/local"
	"github.com/kennethkimachia/keyharbor/internal/model"
	"github.com/kennethkimachia/keyharbor/internal/secret"
	"github.com/kennethkimachia/keyharbor/internal/trust"
)

// ErrRemoteInUse means init was pointed at a repository that has content.
var ErrRemoteInUse = errors.New("the remote is not empty. To use an existing vault on this machine, run 'keyharbor restore'. For a new vault, use a new, empty repository")

// ErrForged means a restore found a vault that does not match the user's
// recovery sheet.
var ErrForged = errors.New("the check code does not match this vault. Either it was mistyped, or the vault was replaced with a forged one. Nothing was changed")

// Setup holds what init and restore need to know about this device.
type Setup struct {
	Remote     string
	DeviceName string
	Passphrase secret.Value
	// WorkFactor is the scrypt cost of the key file, as a power of two.
	WorkFactor int
	// SigningKey is the path of an SSH key, or empty.
	SigningKey string
	Now        func() time.Time
}

// RecoverySheet is what the user must write down when a vault is created. It
// is never stored.
type RecoverySheet struct {
	Key       secret.Value
	CheckCode string
}

// Create makes a new vault in an empty remote. It calls confirm with the
// recovery sheet, and stops without a trace if confirm returns an error.
func Create(ctx context.Context, home local.Home, s Setup, confirm func(RecoverySheet) error) (*Vault, error) {
	if refs, err := gitx.Refs(ctx, s.Remote); err != nil {
		return nil, err
	} else if refs > 0 {
		return nil, ErrRemoteInUse
	}
	d, err := newDevice(ctx, home, s)
	if err != nil {
		return nil, err
	}
	defer d.close()

	recovery, err := crypt.GenerateIdentity()
	if err != nil {
		return nil, err
	}
	d.creds.vaultID, d.creds.token = model.NewID(), newToken()
	if err := confirm(RecoverySheet{recovery.Secret(), checkCode(d.creds.vaultID, d.creds.token)}); err != nil {
		return nil, err
	}

	keys := []trust.Key{d.entry(), {
		Role: trust.Recovery, Name: "recovery key", Recipient: recovery.Recipient().String(), AddedAt: d.now,
	}}
	return d.finish(ctx, home, &Snapshot{}, keys, nil)
}

// Restore sets up this machine from the remote and the recovery sheet alone.
//
// keep is called with the vault's other devices and returns the ones that may
// stay. The rest lose access to future versions, but can still read anything
// they already downloaded.
func Restore(ctx context.Context, home local.Home, s Setup, recoveryKey secret.Value, code string, keep func([]trust.Key) ([]trust.Key, error)) (*Vault, error) {
	recovery, err := crypt.ParseIdentity(recoveryKey)
	if err != nil {
		return nil, err
	}
	d, err := newDevice(ctx, home, s)
	if err != nil {
		return nil, err
	}
	defer d.close()

	commit, err := d.repo.Fetch(ctx)
	if err != nil {
		return nil, err
	}
	_, sealed, err := readManifest(ctx, d.repo, commit)
	if err != nil {
		return nil, err
	}
	e, err := unseal(kindManifest, sealed, recovery)
	if errors.Is(err, crypt.ErrWrongKey) {
		return nil, errors.New("this recovery key does not open this vault")
	}
	if err != nil {
		return nil, err
	}
	token := secret.New(e.Token)
	if !SameCheckCode(code, checkCode(e.VaultID, token)) {
		return nil, ErrForged
	}
	d.creds.vaultID, d.creds.token = e.VaultID, token

	// From here on the token is known to be genuine, so the usual checks hold.
	before, err := loadSnapshot(ctx, d.repo, commit, credentials{e.VaultID, token, recovery})
	if err != nil {
		return nil, err
	}
	var others []trust.Key
	var recoveryEntry trust.Key
	for _, k := range before.manifest.Keys {
		if k.Role == trust.Recovery {
			recoveryEntry = k
		} else {
			others = append(others, k)
		}
	}
	if recoveryEntry.Recipient != recovery.Recipient().String() {
		return nil, ErrTampered
	}
	kept, err := keep(others)
	if err != nil {
		return nil, err
	}
	if slices.ContainsFunc(kept, func(k trust.Key) bool { return strings.EqualFold(k.Name, s.DeviceName) }) {
		return nil, fmt.Errorf("a device you kept is already named %q. Choose another name with --device-name", s.DeviceName)
	}
	return d.finish(ctx, home, before, append(kept, d.entry(), recoveryEntry), before.Projects())
}

// device is a device that is being set up in a staging directory.
type device struct {
	setup  Setup
	staged local.Home
	repo   *gitx.Repo
	creds  credentials
	now    time.Time
	signer string
	undo   func()
}

// close removes the staging directory, if it was not moved into place.
func (d *device) close() {
	d.undo()
	d.staged.Discard()
}

func newDevice(ctx context.Context, home local.Home, s Setup) (_ *device, err error) {
	if err := model.CheckLabel(s.DeviceName); err != nil {
		return nil, fmt.Errorf("device name: %w", err)
	}
	d := &device{setup: s, now: s.Now().UTC()}
	if s.SigningKey != "" {
		if d.signer, d.setup.SigningKey, err = signing(s.SigningKey); err != nil {
			return nil, err
		}
	}
	if d.creds.key, err = crypt.GenerateIdentity(); err != nil {
		return nil, err
	}
	if d.staged, err = home.Stage(); err != nil {
		return nil, err
	}
	d.undo = interrupt.Do(d.staged.Discard)
	if d.repo, err = gitx.Init(ctx, d.staged.Repo(), s.Remote); err != nil {
		d.close()
		return nil, err
	}
	return d, nil
}

func (d *device) entry() trust.Key {
	return trust.Key{Role: trust.Device, Name: d.setup.DeviceName, Recipient: d.creds.key.Recipient().String(), AddedAt: d.now}
}

// finish writes the new version of the vault and the local files, pushes, and
// only then puts the local files in place.
func (d *device) finish(ctx context.Context, home local.Home, before *Snapshot, keys []trust.Key, reencrypt []*model.Project) (*Vault, error) {
	after, err := before.write(ctx, d.repo, d.creds, next{keys, reencrypt, d.now, d.setup.SigningKey})
	if err != nil {
		return nil, err
	}
	state := &local.State{
		VaultID: d.creds.vaultID, Remote: d.setup.Remote, Commit: after.commit, Revision: after.manifest.Revision,
		Trusted: keys, SigningKey: d.setup.SigningKey, AcceptedAt: d.now,
	}
	if d.signer != "" {
		state.Signers = []string{d.signer}
	}
	sealed, err := d.creds.lock(d.setup.Passphrase, d.setup.WorkFactor)
	if err != nil {
		return nil, err
	}
	if err := local.WriteFile(d.staged.IdentityFile(), sealed); err != nil {
		return nil, err
	}
	if err := d.staged.SaveState(state); err != nil {
		return nil, err
	}
	if err := d.repo.Accept(ctx, after.commit); err != nil {
		return nil, err
	}
	if err := d.repo.Push(ctx, after.commit); errors.Is(err, gitx.ErrUnconfirmed) {
		return nil, fmt.Errorf("%w, and this device was not set up. Run the same command again. If a new vault then says the remote is not empty, use 'keyharbor restore' with your recovery sheet: %w", gitx.ErrUnconfirmed, err)
	} else if err != nil {
		return nil, err
	}
	if err := home.Commit(d.staged); err != nil {
		return nil, fmt.Errorf("the vault was saved, but this device was not set up. Run 'keyharbor restore' to try again: %w", err)
	}
	return &Vault{home: home, state: state, creds: d.creds, now: d.setup.Now, current: after}, nil
}
