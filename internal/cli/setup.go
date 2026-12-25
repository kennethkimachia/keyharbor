package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/spf13/cobra"

	"github.com/kennethkimachia/keyharbor/internal/gitx"
	"github.com/kennethkimachia/keyharbor/internal/local"
	"github.com/kennethkimachia/keyharbor/internal/model"
	"github.com/kennethkimachia/keyharbor/internal/secret"
	"github.com/kennethkimachia/keyharbor/internal/trust"
	"github.com/kennethkimachia/keyharbor/internal/vault"
)

const (
	minPassphrase = 12
	maxAttempts   = 3
)

// deviceOptions are shared by init and restore.
type deviceOptions struct {
	remote     string
	name       string
	signingKey string
}

func (o *deviceOptions) flags(cmd *cobra.Command) {
	cmd.Flags().StringVar(&o.remote, "remote", "", "address of the private vault repository (required)")
	cmd.Flags().StringVar(&o.name, "device-name", "", "name for this machine (default: its host name)")
	cmd.Flags().StringVar(&o.signingKey, "signing-key", "", "SSH key to sign commits with; unsigned changes are then refused")
}

func (a *App) setup(o deviceOptions) (vault.Setup, error) {
	if o.remote == "" {
		return vault.Setup{}, usagef("--remote is required")
	}
	if err := gitx.CheckRemote(o.remote); err != nil {
		return vault.Setup{}, usagef("%v", err)
	}
	if o.name == "" {
		o.name, _ = os.Hostname()
	}
	if err := model.CheckLabel(o.name); err != nil {
		return vault.Setup{}, usagef("--device-name: %v", err)
	}
	return vault.Setup{Remote: o.remote, DeviceName: o.name, SigningKey: o.signingKey, WorkFactor: a.WorkFactor, Now: a.Now}, nil
}

func (a *App) initCommand() *cobra.Command {
	var o deviceOptions
	cmd := &cobra.Command{
		Use:   "init --remote <address>",
		Short: "Create a new vault in an empty private repository",
		Long: "Creates a new vault in an empty private Git repository, a key for this device,\n" +
			"and a recovery key that is shown once and never stored.\n\n" +
			"If this device already belongs to the vault but its local copy was deleted, init\n" +
			"downloads it again. To use an existing vault on a new machine, run restore.",
		Args: noArgs(noExtraArgs),
		RunE: func(cmd *cobra.Command, _ []string) error { return a.init(cmd.Context(), o) },
	}
	o.flags(cmd)
	return cmd
}

func (a *App) init(ctx context.Context, o deviceOptions) error {
	setup, err := a.setup(o)
	if err != nil {
		return err
	}
	home, err := local.Locate(a.Getenv)
	if err != nil {
		return err
	}
	if home.Exists() {
		return a.reconnect(ctx, home, o.remote)
	}
	if err := home.CheckLocation(); err != nil {
		return err
	}
	if err := a.checkVisibility(ctx, o.remote); err != nil {
		return err
	}
	if refs, err := gitx.Refs(ctx, o.remote); err != nil {
		return err
	} else if refs > 0 {
		return vault.ErrRemoteInUse
	}
	if setup.Passphrase, err = a.newPassphrase(); err != nil {
		return err
	}
	v, err := vault.Create(ctx, home, setup, a.confirmRecoverySheet)
	if err != nil {
		return err
	}
	a.say("\nThe vault is ready. Local files are in %s.", home.Dir())
	a.say("This device is %q, fingerprint %s.", v.Self().Name, v.Self().Fingerprint())
	a.say("Next: keyharbor import <file> --project <name> --env development")
	return nil
}

// reconnect downloads the vault again on a device that already has its key.
func (a *App) reconnect(ctx context.Context, home local.Home, remote string) error {
	state, err := home.LoadState()
	if err != nil {
		return err
	}
	_, err = os.Lstat(home.Repo())
	if state.Remote != remote || !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%w, in %s", local.ErrAlreadySetUp, home.Dir())
	}
	s, err := a.unlock()
	if err != nil {
		return err
	}
	defer s.release()
	if err := a.pull(ctx, s.Vault); err != nil {
		return err
	}
	a.say("Connected to the vault again.")
	return nil
}

func (a *App) newPassphrase() (secret.Value, error) {
	a.say("Choose a passphrase for this device. It protects the key file on this machine\nand is asked for on every use. Several random words work well.")
	for range maxAttempts {
		first, err := a.Term.Hidden("New passphrase: ")
		if err != nil {
			return secret.Value{}, err
		}
		if utf8.RuneCountInString(first.Reveal()) < minPassphrase {
			a.say("Please use at least %d characters.", minPassphrase)
			continue
		}
		second, err := a.Term.Hidden("Repeat it: ")
		if err != nil {
			return secret.Value{}, err
		}
		if first.Equal(second) {
			return first, nil
		}
		a.say("The two did not match.")
	}
	return secret.Value{}, errors.New("no passphrase was set, and nothing was changed")
}

// confirmRecoverySheet shows the recovery key on a screen that leaves no
// scrollback, then asks for it back with the screen cleared, so the user has
// to read it from the copy they saved.
func (a *App) confirmRecoverySheet(sheet vault.RecoverySheet) error {
	text := secret.New("RECOVERY SHEET\n\n" +
		"Recovery key:\n\n  " + sheet.Key.Reveal() + "\n\n" +
		"Check code:\n\n  " + sheet.CheckCode + "\n\n" +
		"This is the only way back into the vault if you lose this machine or forget the\n" +
		"passphrase. It is shown once and KeyHarbor keeps no copy. Anyone who has the\n" +
		"recovery key and the vault repository can read every secret.\n\n" +
		"Write both on paper, or save them in a password manager that you can still open\n" +
		"without this machine. You will be asked to enter them next.\n\n")
	for range maxAttempts {
		if err := a.Term.Private(text, func() error {
			_, err := a.Term.Line("Press Enter once you have saved both: ")
			return err
		}); err != nil {
			return err
		}
		key, err := a.Term.Hidden("Enter the recovery key from your saved copy: ")
		if err != nil {
			return err
		}
		code, err := a.Term.Line("Enter the check code: ")
		if err != nil {
			return err
		}
		if secret.New(strings.ToUpper(strings.TrimSpace(key.Reveal()))).Equal(sheet.Key) && vault.SameCheckCode(code, sheet.CheckCode) {
			return nil
		}
		a.say("That does not match. The recovery sheet will be shown again.")
	}
	return errors.New("the recovery key was not confirmed, so no vault was created")
}

func (a *App) restoreCommand() *cobra.Command {
	var o deviceOptions
	cmd := &cobra.Command{
		Use:   "restore --remote <address>",
		Short: "Set up this machine from an existing vault and the recovery key",
		Long: "Opens an existing vault with the recovery key and check code, creates a new key\n" +
			"for this machine, and encrypts the vault again. Other devices are removed unless\n" +
			"you choose to keep them.",
		Args: noArgs(noExtraArgs),
		RunE: func(cmd *cobra.Command, _ []string) error { return a.restore(cmd.Context(), o) },
	}
	o.flags(cmd)
	return cmd
}

func (a *App) restore(ctx context.Context, o deviceOptions) error {
	setup, err := a.setup(o)
	if err != nil {
		return err
	}
	home, err := local.Locate(a.Getenv)
	if err != nil {
		return err
	}
	if home.Exists() {
		return fmt.Errorf("%w. To start again, first move %s somewhere else", local.ErrAlreadySetUp, home.Dir())
	}
	if err := home.CheckLocation(); err != nil {
		return err
	}
	if err := a.checkVisibility(ctx, o.remote); err != nil {
		return err
	}
	key, err := a.Term.Hidden("Recovery key: ")
	if err != nil {
		return err
	}
	code, err := a.Term.Line("Check code: ")
	if err != nil {
		return err
	}
	if setup.Passphrase, err = a.newPassphrase(); err != nil {
		return err
	}

	removed := 0
	v, err := vault.Restore(ctx, home, setup, key, code, func(others []trust.Key) ([]trust.Key, error) {
		kept, err := a.chooseDevices(others)
		removed = len(others) - len(kept)
		return kept, err
	})
	if err != nil {
		return err
	}
	a.say("\nRestored %s. Local files are in %s.", count(len(v.Current().Projects()), "project"), home.Dir())
	a.say("This device is %q, fingerprint %s.", v.Self().Name, v.Self().Fingerprint())
	if removed > 0 {
		a.say("\nRemoved devices cannot read future changes, but they can still read everything\n" +
			"they already downloaded, and old Git history stays readable with their keys. If a\n" +
			"device was lost or stolen, replace the secrets themselves at each service.")
	}
	return nil
}

func (a *App) chooseDevices(others []trust.Key) ([]trust.Key, error) {
	var kept []trust.Key
	for _, k := range others {
		a.say("\nThe vault can also be opened by %q, added %s.\nFingerprint: %s", k.Name, date(k.AddedAt), k.Fingerprint())
		answer, err := a.Term.Line("Type keep if you still use it, or press Enter to remove it: ")
		if err != nil {
			return nil, err
		}
		if strings.EqualFold(strings.TrimSpace(answer), "keep") {
			kept = append(kept, k)
		}
	}
	return kept, nil
}

func date(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.Local().Format("2006-01-02")
}

func count(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}
