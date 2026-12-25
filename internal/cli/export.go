package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/kennethkimachia/keyharbor/internal/dotenv"
	"github.com/kennethkimachia/keyharbor/internal/gitx"
	"github.com/kennethkimachia/keyharbor/internal/local"
	"github.com/kennethkimachia/keyharbor/internal/model"
	"github.com/kennethkimachia/keyharbor/internal/prompt"
	"github.com/kennethkimachia/keyharbor/internal/vault"
)

func (a *App) exportCommand() *cobra.Command {
	var (
		t      target
		output string
		force  bool
	)
	cmd := &cobra.Command{
		Use:   "export -p <project> -e <env> --output <file>",
		Short: "Write a plain-text .env file",
		Long: "Writes a project's variables to a .env file in PLAIN TEXT. Prefer 'keyharbor run',\n" +
			"which writes nothing to disk. Inside a Git repository, the file must be ignored\n" +
			"by Git.",
		Args: noArgs(noExtraArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			env, err := t.environment()
			if err != nil {
				return err
			}
			if output == "" {
				return usagef("--output is required, for example --output .env.local")
			}
			path, err := checkExportPath(cmd.Context(), output, force)
			if err != nil {
				return err
			}
			var data []byte
			err = a.read(cmd.Context(), func(_ *session, s *vault.Snapshot) error {
				p, err := find(s, t.project)
				if err != nil {
					return err
				}
				if data, err = envFile(p, env); err != nil {
					return err
				}
				a.say("\nWARNING: this writes %s of %s, %s, in PLAIN TEXT to\n  %s\nAny program you run can read the file, and backups may copy it.\n",
					count(len(p.Environments[env]), "secret"), p.Name, env, path)
				return prompt.Confirm(a.Term, "Write the file?", "export")
			})
			if err != nil {
				return err
			}
			write := local.CreateFile
			if force {
				write = local.WriteFile
			}
			if err := write(path, data); err != nil {
				return fmt.Errorf("could not write the file: %w", err)
			}
			a.say("Wrote %s. Delete it when you no longer need it.", path)
			return nil
		},
	}
	t.flags(cmd)
	cmd.Flags().StringVarP(&output, "output", "o", "", "file to write (required)")
	cmd.Flags().BoolVar(&force, "force", false, "replace the file if it exists")
	return cmd
}

// checkExportPath refuses places where a plain-text file is likely to leak or
// to destroy something.
func checkExportPath(ctx context.Context, output string, force bool) (string, error) {
	path, err := filepath.Abs(output)
	if err != nil {
		return "", err
	}
	info, err := os.Lstat(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return "", err
	case !info.Mode().IsRegular():
		return "", errors.New("the output path exists and is not a regular file")
	case !force:
		return "", errors.New("the file already exists. Use --force to replace it")
	}
	if parent, err := os.Stat(filepath.Dir(path)); err != nil || !parent.IsDir() {
		return "", errors.New("the output directory does not exist")
	}
	if root := local.GitWorkTree(path); root != "" {
		ignored, err := gitx.IsIgnored(ctx, root, path)
		if err != nil {
			return "", err
		}
		if !ignored {
			return "", fmt.Errorf("%s is inside a Git repository that would track it. Add it to .gitignore first", path)
		}
	}
	return path, nil
}

func envFile(p *model.Project, env model.Environment) ([]byte, error) {
	names := p.Names(env)
	if len(names) == 0 {
		return nil, fmt.Errorf("%s has no variables for %s", p.Name, env)
	}
	entries := make([]dotenv.Entry, len(names))
	for i, name := range names {
		entries[i] = dotenv.Entry{Key: name, Value: p.Environments[env][name].Value}
	}
	return dotenv.Format(entries)
}
