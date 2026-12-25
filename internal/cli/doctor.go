package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"

	"github.com/spf13/cobra"

	"github.com/kennethkimachia/keyharbor/internal/gitx"
	"github.com/kennethkimachia/keyharbor/internal/local"
	"github.com/kennethkimachia/keyharbor/internal/vault"
)

// checkup collects the results of doctor.
type checkup struct {
	app    *App
	failed int
}

func (c *checkup) ok(format string, args ...any)   { c.print("ok", format, args...) }
func (c *checkup) warn(format string, args ...any) { c.print("WARN", format, args...) }
func (c *checkup) fail(format string, args ...any) {
	c.failed++
	c.print("FAIL", format, args...)
}

func (c *checkup) print(label, format string, args ...any) {
	fmt.Fprintf(c.app.Out, "%-5s %s\n", label, fmt.Sprintf(format, args...))
}

func (a *App) doctorCommand() *cobra.Command {
	var noUnlock bool
	cmd := &cobra.Command{
		Use:   "doctor",
		Short: "Check file permissions, trusted keys and the vault repository",
		Args:  noArgs(noExtraArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			c := &checkup{app: a}
			if err := a.doctor(cmd.Context(), c, noUnlock); err != nil {
				return err
			}
			if c.failed > 0 {
				return fmt.Errorf("%s failed", count(c.failed, "check"))
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&noUnlock, "no-unlock", false, "skip the checks that need the passphrase")
	return cmd
}

func (a *App) doctor(ctx context.Context, c *checkup, noUnlock bool) error {
	version, err := gitx.Version(ctx)
	if err != nil {
		return err
	}
	c.ok("git %s is installed", version)

	home, err := local.Locate(a.Getenv)
	if err != nil {
		return err
	}
	if !home.Exists() {
		return local.ErrNotSetUp
	}
	a.checkFiles(c, home)

	state, err := home.LoadState()
	if err != nil {
		c.fail("The pinned state cannot be used: %v", err)
		return nil
	}
	if err := gitx.CheckRemote(state.Remote); err != nil {
		c.fail("%v", err)
		return nil
	}
	a.checkRemote(ctx, c, home, state)
	if noUnlock {
		c.warn("The vault's content and keys were not checked (--no-unlock)")
		return nil
	}
	return a.checkVault(ctx, c, state)
}

func (a *App) checkFiles(c *checkup, home local.Home) {
	if err := home.CheckLocation(); err != nil {
		c.fail("%v", err)
	}
	private := true
	for _, path := range []string{home.Dir(), home.IdentityFile(), home.StateFile(), home.Repo(), home.SignersFile()} {
		err := local.CheckPrivate(path)
		if errors.Is(err, os.ErrNotExist) && path == home.SignersFile() {
			continue // Only there if signing is on.
		}
		if err != nil {
			private = false
			c.fail("%v", err)
		}
	}
	if private && runtime.GOOS != "windows" {
		c.ok("Local files are readable only by you (%s)", home.Dir())
	} else if private {
		c.warn("File permissions cannot be checked on this system. Local files are in %s", home.Dir())
	}
}

func (a *App) checkRemote(ctx context.Context, c *checkup, home local.Home, state *local.State) {
	switch a.Probe(ctx, state.Remote) {
	case gitx.Public:
		c.fail("The vault repository is PUBLIC. Make it private now. Its history may already have been copied, so replace the secrets if you have any doubt")
	case gitx.NotPublic:
		c.ok("The vault repository cannot be read without signing in")
	case gitx.Local:
		c.ok("The vault repository is a folder on this machine or network")
	default:
		c.warn("Could not check whether the vault repository is private. Please check it yourself")
	}

	switch status, err := vault.CompareRemote(ctx, home); {
	case err != nil:
		c.fail("Git: %v", err)
	case status == vault.Behind:
		c.warn("Git: the remote has newer changes. Run 'keyharbor sync'")
	default:
		c.ok("Git: the local copy is intact and up to date")
	}
	if len(state.Signers) > 0 {
		c.ok("Commits must be signed by one of %s", count(len(state.Signers), "trusted key"))
	} else {
		c.warn("Signed commits are off. See 'keyharbor sync --help' to turn them on")
	}
}

func (a *App) checkVault(ctx context.Context, c *checkup, state *local.State) error {
	s, err := a.unlock()
	if err != nil {
		return err
	}
	defer s.release()
	snapshot, err := s.Load(ctx)
	if err != nil {
		c.fail("The vault: %v", err)
		return nil
	}
	c.ok("The vault opens, every file is genuine, and its keys match the pinned ones (%s)", count(len(snapshot.Projects()), "project"))

	fmt.Fprintln(a.Out, "\nKeys that can open the vault:")
	self := s.Self()
	for _, k := range state.Trusted {
		note := ""
		if k.Recipient == self.Recipient {
			note = "  <- this device"
		}
		fmt.Fprintf(a.Out, "  %-9s %-20s %s%s\n", k.Role, k.Name, k.Fingerprint(), note)
	}
	return nil
}
