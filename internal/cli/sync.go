package cli

import (
	"context"

	"github.com/spf13/cobra"

	"github.com/kennethkimachia/keyharbor/internal/vault"
)

func (a *App) syncCommand() *cobra.Command {
	var signWith, trustSigner string
	cmd := &cobra.Command{
		Use:   "sync",
		Short: "Get the newest vault and show which variables changed",
		Long: "Downloads the newest version of the vault, checks it, and lists the variables\n" +
			"that changed, by name only. There is never anything waiting to be uploaded,\n" +
			"because a change is only saved once the remote has accepted it.",
		Args: noArgs(noExtraArgs),
		RunE: func(cmd *cobra.Command, _ []string) error { return a.sync(cmd.Context(), signWith, trustSigner) },
	}
	cmd.Flags().StringVar(&signWith, "signing-key", "", "sign commits with this SSH key from now on, and refuse unsigned ones")
	cmd.Flags().StringVar(&trustSigner, "trust-signer", "", "accept commits signed by this SSH public key file")
	return cmd
}

func (a *App) sync(ctx context.Context, signWith, trustSigner string) error {
	s, err := a.unlock()
	if err != nil {
		return err
	}
	defer s.release()

	// A new signer has to be trusted before its commits can be accepted.
	if trustSigner != "" {
		fingerprint, err := s.TrustSigner(trustSigner)
		if err != nil {
			return err
		}
		a.say("Commits signed by %s are now accepted.", fingerprint)
	}
	if err := a.checkVisibility(ctx, s.Remote()); err != nil {
		return err
	}
	pulled, err := s.Pull(ctx, a.approveKeys)
	if err != nil {
		return err
	}
	a.report(pulled)
	if signWith != "" {
		if err := s.SignWith(signWith); err != nil {
			return err
		}
		a.say("From now on this device signs its commits and refuses unsigned ones.")
	}
	return nil
}

func (a *App) report(pulled *vault.Pulled) {
	if pulled.UpToDate {
		a.say("Already up to date.")
		return
	}
	for _, p := range pulled.Projects {
		a.say("%s", describe(p))
		for _, c := range p.Variables {
			a.say("  %-9s %-12s %s", c.Kind, c.Environment, c.Name)
		}
	}
	if len(pulled.Projects) == 0 {
		a.say("Synced. No variables changed.")
	}
}
