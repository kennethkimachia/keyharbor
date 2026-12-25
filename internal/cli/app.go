// Package cli defines KeyHarbor's commands.
//
// Two rules hold for everything in this package. Secret values are never read
// from command arguments. And messages, including errors, may name projects,
// environments and variables, but never contain values.
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
	"unicode"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/kennethkimachia/keyharbor/internal/crypt"
	"github.com/kennethkimachia/keyharbor/internal/gitx"
	"github.com/kennethkimachia/keyharbor/internal/local"
	"github.com/kennethkimachia/keyharbor/internal/model"
	"github.com/kennethkimachia/keyharbor/internal/prompt"
	"github.com/kennethkimachia/keyharbor/internal/trust"
	"github.com/kennethkimachia/keyharbor/internal/vault"
)

// App holds everything a command touches outside its own code, so that tests
// can replace it.
type App struct {
	In       io.Reader
	Out, Err io.Writer
	// OutIsTerminal guards commands that show secrets on screen.
	OutIsTerminal bool
	Term          prompt.Terminal
	Getenv        func(string) string
	Environ       func() []string
	Now           func() time.Time
	WorkFactor    int
	Version       string
	// Probe finds out who can read a remote.
	Probe func(context.Context, string) gitx.Visibility
	// BeforeExec undoes process hardening that a child should not inherit.
	BeforeExec func()
}

// New returns an App connected to the real system.
func New() *App {
	return &App{
		In: os.Stdin, Out: os.Stdout, Err: os.Stderr,
		OutIsTerminal: term.IsTerminal(int(os.Stdout.Fd())),
		Term:          prompt.TTY{},
		Getenv:        os.Getenv, Environ: os.Environ,
		Now:        time.Now,
		WorkFactor: crypt.DefaultWorkFactor,
		Version:    "dev",
		Probe:      gitx.Probe,
		BeforeExec: func() {},
	}
}

// exitError carries the exit code of a command started by "run".
type exitError struct {
	code int
	err  error
}

func (e *exitError) Error() string {
	if e.err == nil {
		return "the command failed"
	}
	return e.err.Error()
}

// errUsage marks a mistake in how a command was typed.
var errUsage = errors.New("usage")

func usagef(format string, args ...any) error {
	return fmt.Errorf("%w: %s", errUsage, fmt.Sprintf(format, args...))
}

// Run executes one command line and returns the process exit code.
func (a *App) Run(ctx context.Context, args []string) int {
	root := a.root()
	root.SetArgs(args)
	root.SetIn(a.In)
	root.SetOut(a.Out)
	root.SetErr(a.Err)

	err := root.ExecuteContext(ctx)
	if err == nil {
		return 0
	}
	if exit, ok := errors.AsType[*exitError](err); ok {
		if exit.err != nil {
			a.say("Error: %v", exit)
		}
		return exit.code
	}
	message, wasUsage := strings.CutPrefix(err.Error(), errUsage.Error()+": ")
	a.say("Error: %s", message)
	if wasUsage {
		return 2
	}
	return 1
}

func (a *App) root() *cobra.Command {
	root := &cobra.Command{
		Use:   "keyharbor",
		Short: "Keep environment variables encrypted, and synced through a private Git repository",
		Long: "KeyHarbor stores environment variables for many projects, encrypted on this\n" +
			"machine and synced through a private Git repository.\n\n" +
			"Never type a secret value as part of a command. KeyHarbor asks for it instead.",
		Version:       a.Version,
		SilenceErrors: true,
		SilenceUsage:  true,
		// Cobra's own message would repeat what was typed, which may be a secret.
		Args: noArgs("unknown command. Run 'keyharbor --help' for the list"),
		RunE: func(cmd *cobra.Command, _ []string) error { return cmd.Help() },
	}
	root.SetFlagErrorFunc(func(cmd *cobra.Command, _ error) error {
		return usagef("an option is unknown or has a missing or invalid value. Run '%s --help'", cmd.CommandPath())
	})
	root.AddCommand(
		a.initCommand(), a.restoreCommand(),
		a.importCommand(), a.setCommand(), a.unsetCommand(), a.projectCommand(),
		a.listCommand(), a.showCommand(), a.runCommand(), a.exportCommand(),
		a.syncCommand(), a.doctorCommand(),
	)
	return root
}

func noArgs(message string) cobra.PositionalArgs {
	return func(_ *cobra.Command, args []string) error {
		if len(args) > 0 {
			return usagef("%s", message)
		}
		return nil
	}
}

func oneArg(what string) cobra.PositionalArgs {
	return func(cmd *cobra.Command, args []string) error {
		if len(args) != 1 {
			return usagef("expected exactly one %s. Run '%s --help'", what, cmd.CommandPath())
		}
		return nil
	}
}

const noExtraArgs = "this command takes options only. Never put a secret value on the command line"

// say writes a line for the user to standard error, which keeps standard
// output clean for results.
func (a *App) say(format string, args ...any) { fmt.Fprintf(a.Err, format+"\n", args...) }

// target is the project and environment a command works on.
type target struct {
	project string
	env     string
}

func (t *target) flags(cmd *cobra.Command) {
	cmd.Flags().StringVarP(&t.project, "project", "p", "", "project name (required)")
	cmd.Flags().StringVarP(&t.env, "env", "e", "", "development, preview or production (required)")
}

// environment checks both options. Neither has a default, because guessing
// could put a production secret in the wrong place.
func (t *target) environment() (model.Environment, error) {
	if t.project == "" || t.env == "" {
		return "", usagef("both --project and --env are required")
	}
	env, err := model.ParseEnvironment(t.env)
	if err != nil {
		return "", usagef("%v", err)
	}
	return env, nil
}

// session is an unlocked vault, held under a lock.
type session struct {
	*vault.Vault
	home    local.Home
	release func()
}

func (a *App) unlock() (*session, error) {
	home, err := local.Locate(a.Getenv)
	if err != nil {
		return nil, err
	}
	if _, err := home.LoadState(); err != nil {
		return nil, err // Do not ask for a passphrase that cannot be used.
	}
	release, err := home.Lock()
	if err != nil {
		return nil, err
	}
	passphrase, err := a.Term.Hidden("Passphrase: ")
	if err != nil {
		release()
		return nil, err
	}
	v, err := vault.Unlock(home, passphrase, a.Now)
	if err != nil {
		release()
		return nil, err
	}
	return &session{v, home, release}, nil
}

// read runs do with the last accepted version of the vault. It works offline.
func (a *App) read(ctx context.Context, do func(*session, *vault.Snapshot) error) error {
	s, err := a.unlock()
	if err != nil {
		return err
	}
	defer s.release()
	snapshot, err := s.Load(ctx)
	if err != nil {
		return err
	}
	return do(s, snapshot)
}

// change pulls, lets edit change one project, and saves it. If edit returns a
// nil project, there is nothing to save.
func (a *App) change(ctx context.Context, edit func(*vault.Snapshot) (*model.Project, error)) error {
	s, err := a.unlock()
	if err != nil {
		return err
	}
	defer s.release()
	if err := a.checkVisibility(ctx, s.Remote()); err != nil {
		return err
	}
	if err := a.pull(ctx, s.Vault); err != nil {
		return err
	}
	p, err := edit(s.Current())
	if err != nil || p == nil {
		return err
	}
	return s.Save(ctx, p)
}

// pull syncs and tells the user what changed.
func (a *App) pull(ctx context.Context, v *vault.Vault) error {
	pulled, err := v.Pull(ctx, a.approveKeys)
	if err != nil {
		return err
	}
	if !pulled.UpToDate {
		a.say("The vault had newer changes:")
		a.report(pulled)
	}
	return nil
}

func describe(c model.ProjectChange) string {
	switch {
	case c.Kind == model.Added:
		return c.Name + " is new"
	case c.Kind == model.Removed:
		return c.Name + " was removed"
	case c.Details:
		return c.Name + " changed, including its details"
	}
	return c.Name + " changed"
}

// approveKeys shows how the vault's keys differ from the pinned ones and asks
// before trusting them.
func (a *App) approveKeys(c trust.Change) error {
	a.say("\nSTOP: the vault's keys are not the ones this device trusts.\n")
	for _, k := range c.Added {
		a.say("  New key:     %s (%s)\n  Fingerprint: %s\n", k.Name, k.Role, k.Fingerprint())
	}
	for _, k := range c.Removed {
		a.say("  Removed key: %s (%s)\n  Fingerprint: %s\n", k.Name, k.Role, k.Fingerprint())
	}
	a.say("This is expected only if you just restored the vault on another machine.")
	a.say("Run 'keyharbor doctor' there and compare the fingerprint. If you trust a new\nkey, whoever holds it can read every secret in the vault.\n")
	if err := prompt.Confirm(a.Term, "Accept these changes?", "trust"); err != nil {
		if errors.Is(err, prompt.ErrDeclined) {
			return vault.ErrUntrusted
		}
		return err
	}
	return nil
}

var errPublic = errors.New("anyone on the internet can read this repository. KeyHarbor will not push to it. Make it private first")

// checkVisibility refuses a public remote. Encryption should hold even then,
// but a public vault gives everyone unlimited time to attack it.
func (a *App) checkVisibility(ctx context.Context, remote string) error {
	switch a.Probe(ctx, remote) {
	case gitx.Public:
		return errPublic
	case gitx.Unknown:
		a.say("Warning: could not check whether the vault repository is private. Please check it yourself.")
	}
	return nil
}

// find returns an existing project, or an error that lists the choices.
func find(s *vault.Snapshot, name string) (*model.Project, error) {
	if p := s.Find(name); p != nil {
		return p, nil
	}
	return nil, fmt.Errorf("there is no project named %q. Run 'keyharbor list' to see them", printable(name))
}

// findOrCreate returns a project, asking before it creates one, so that a typo
// does not scatter secrets over two projects.
func (a *App) findOrCreate(s *vault.Snapshot, name string, create bool) (*model.Project, error) {
	if p := s.Find(name); p != nil {
		return p, nil
	}
	p, err := model.NewProject(name)
	if err != nil {
		return nil, fmt.Errorf("project name: %w", err)
	}
	if !create {
		if err := prompt.Confirm(a.Term, fmt.Sprintf("There is no project named %q. Create it?", p.Name), "yes"); err != nil {
			return nil, err
		}
	}
	return p, nil
}

// printable makes text safe to show: control characters could otherwise move
// the cursor or rewrite what is already on screen.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' || unicode.IsPrint(r) {
			return r
		}
		return '\uFFFD'
	}, s)
}
