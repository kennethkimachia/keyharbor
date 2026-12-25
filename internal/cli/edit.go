package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/spf13/cobra"

	"github.com/kennethkimachia/keyharbor/internal/dotenv"
	"github.com/kennethkimachia/keyharbor/internal/model"
	"github.com/kennethkimachia/keyharbor/internal/prompt"
	"github.com/kennethkimachia/keyharbor/internal/secret"
	"github.com/kennethkimachia/keyharbor/internal/vault"
)

const maxInput = 1 << 20

// readInput reads a file or standard input, up to a sensible size.
func readInput(r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxInput+1))
	if err != nil {
		return nil, errors.New("could not read the input")
	}
	if len(data) > maxInput {
		return nil, fmt.Errorf("the input is larger than the %d MB limit", maxInput>>20)
	}
	return data, nil
}

func (a *App) importCommand() *cobra.Command {
	var (
		t                 target
		service           string
		create, overwrite bool
	)
	cmd := &cobra.Command{
		Use:   "import <file>",
		Short: "Add the variables from a .env file to a project",
		Long: "Adds every variable from a .env file to one environment of a project. Use - to\n" +
			"read standard input. Variables that are not in the file are left alone.",
		Args: oneArg("file"),
		RunE: func(cmd *cobra.Command, args []string) error {
			env, err := t.environment()
			if err != nil {
				return err
			}
			if err := checkContext(service, ""); err != nil {
				return err
			}
			file, err := a.readEnvFile(args[0])
			if err != nil {
				return err
			}
			var saved string
			err = a.change(cmd.Context(), func(s *vault.Snapshot) (*model.Project, error) {
				p, err := a.findOrCreate(s, t.project, create)
				if err != nil {
					return nil, err
				}
				saved, err = a.merge(p, env, file.Entries, service, overwrite)
				if err != nil || saved == "" {
					return nil, err
				}
				return p, nil
			})
			if err != nil {
				return err
			}
			if saved == "" {
				a.say("Nothing to do: %s already has these values.", env)
				return nil
			}
			a.say("Saved to %s, %s: %s.", printable(t.project), env, saved)
			if args[0] != "-" {
				a.say("The original file is still on your disk in plain text. Delete it once you have\nchecked the import, if you no longer need it.")
			}
			return nil
		},
	}
	t.flags(cmd)
	cmd.Flags().StringVar(&service, "service", "", "service these variables belong to, such as clerk")
	cmd.Flags().BoolVar(&create, "create", false, "create the project without asking")
	cmd.Flags().BoolVar(&overwrite, "overwrite", false, "replace existing values without asking")
	return cmd
}

func (a *App) readEnvFile(path string) (*dotenv.File, error) {
	in := a.In
	if path != "-" {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer func() { _ = f.Close() }()
		in = f
	}
	data, err := readInput(in)
	if err != nil {
		return nil, err
	}
	file, err := dotenv.Parse(data)
	if err != nil {
		return nil, fmt.Errorf("could not read the .env file: %w", err)
	}
	if len(file.Entries) == 0 {
		return nil, errors.New("the file has no variables")
	}
	for _, w := range file.Warnings {
		a.say("Warning: %s.", w)
	}
	return file, nil
}

// merge puts entries into a project and describes the result by name.
func (a *App) merge(p *model.Project, env model.Environment, entries []dotenv.Entry, service string, overwrite bool) (string, error) {
	var replaced []string
	for _, e := range entries {
		if old, ok := p.Environments[env][e.Key]; ok && !old.Value.Equal(e.Value) {
			replaced = append(replaced, e.Key)
		}
	}
	if len(replaced) > 0 && !overwrite {
		a.say("These variables already have a different value in %s:\n  %s", env, strings.Join(replaced, "\n  "))
		if err := prompt.Confirm(a.Term, "Replace them?", "yes"); err != nil {
			return "", err
		}
	}
	kinds := map[model.ChangeKind]int{}
	for _, e := range entries {
		kinds[p.Set(env, e.Key, model.Variable{Value: e.Value, Service: service}, a.Now().UTC())]++
		a.warnUnsafeName(e.Key)
	}
	var parts []string
	for _, kind := range []model.ChangeKind{model.Added, model.Updated} {
		if kinds[kind] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", kinds[kind], kind))
		}
	}
	return strings.Join(parts, ", "), nil
}

func (a *App) warnUnsafeName(name string) {
	if unsafeName(name) {
		a.say("Note: %s can change how programs start, so 'run' will refuse it unless you pass --allow %s.", name, name)
	}
}

func checkContext(service, link string) error {
	if service != "" {
		if err := model.CheckLabel(service); err != nil {
			return usagef("--service: %v", err)
		}
	}
	if link != "" {
		if err := model.CheckURL(link); err != nil {
			return usagef("%v", err)
		}
	}
	return nil
}

func checkKey(key string) error {
	if strings.Contains(key, "=") {
		return usagef("give only the name, not NAME=value. The value you typed may now be in your shell\nhistory, so remove it there and replace the secret at the service it belongs to")
	}
	if !dotenv.ValidKey(key) {
		return usagef("a variable name may only use letters, digits and underscores, and cannot start with a digit")
	}
	return nil
}

func (a *App) setCommand() *cobra.Command {
	var (
		t             target
		v             model.Variable
		stdin, create bool
	)
	cmd := &cobra.Command{
		Use:   "set <NAME>",
		Short: "Add or update one variable, asking for its value",
		Long: "Adds or updates one variable. The value is asked for without being shown. With\n" +
			"--stdin it is read from standard input instead, which suits long or multiline\n" +
			"values; one line break at the very end is dropped.",
		Args: oneArg("variable name. The value is asked for separately and must not be typed here"),
		RunE: func(cmd *cobra.Command, args []string) error {
			env, err := t.environment()
			if err != nil {
				return err
			}
			if err := errors.Join(checkKey(args[0]), checkContext(v.Service, v.DashboardURL)); err != nil {
				return err
			}
			if stdin {
				if v.Value, err = a.valueFromInput(); err != nil {
					return err
				}
			}
			kind := model.Unchanged
			err = a.change(cmd.Context(), func(s *vault.Snapshot) (*model.Project, error) {
				p, err := a.findOrCreate(s, t.project, create)
				if err != nil {
					return nil, err
				}
				if !stdin {
					if v.Value, err = a.Term.Hidden(fmt.Sprintf("Value for %s (%s, %s): ", args[0], p.Name, env)); err != nil {
						return nil, err
					}
				}
				if v.Value.Empty() {
					if err := prompt.Confirm(a.Term, "The value is empty. Save it anyway?", "yes"); err != nil {
						return nil, err
					}
				}
				if kind = p.Set(env, args[0], v, a.Now().UTC()); kind == model.Unchanged {
					return nil, nil
				}
				return p, nil
			})
			if err != nil {
				return err
			}
			a.say("%s is %s in %s, %s.", args[0], kind, printable(t.project), env)
			a.warnUnsafeName(args[0])
			return nil
		},
	}
	t.flags(cmd)
	cmd.Flags().StringVar(&v.Service, "service", "", "service this variable belongs to, such as clerk")
	cmd.Flags().StringVar(&v.DashboardURL, "dashboard-url", "", "page where the value can be replaced")
	cmd.Flags().BoolVar(&stdin, "stdin", false, "read the value from standard input")
	cmd.Flags().BoolVar(&create, "create", false, "create the project without asking")
	return cmd
}

func (a *App) valueFromInput() (secret.Value, error) {
	data, err := readInput(a.In)
	if err != nil {
		return secret.Value{}, err
	}
	if !utf8.Valid(data) || slices.Contains(data, 0) {
		return secret.Value{}, errors.New("the value is not text, so it cannot be an environment variable")
	}
	text := strings.TrimSuffix(string(data), "\n")
	return secret.New(strings.TrimSuffix(text, "\r")), nil
}

func (a *App) unsetCommand() *cobra.Command {
	var (
		t   target
		yes bool
	)
	cmd := &cobra.Command{
		Use:   "unset <NAME>",
		Short: "Remove one variable",
		Args:  oneArg("variable name"),
		RunE: func(cmd *cobra.Command, args []string) error {
			env, err := t.environment()
			if err != nil {
				return err
			}
			if err := checkKey(args[0]); err != nil {
				return err
			}
			err = a.change(cmd.Context(), func(s *vault.Snapshot) (*model.Project, error) {
				p, err := find(s, t.project)
				if err != nil {
					return nil, err
				}
				if !p.Unset(env, args[0]) {
					return nil, fmt.Errorf("%s is not set in %s, %s", args[0], p.Name, env)
				}
				if !yes {
					if err := prompt.Confirm(a.Term, fmt.Sprintf("Remove %s from %s, %s?", args[0], p.Name, env), "yes"); err != nil {
						return nil, err
					}
				}
				return p, nil
			})
			if err != nil {
				return err
			}
			a.say("Removed %s. Older versions of the vault in Git history still contain it.", args[0])
			return nil
		},
	}
	t.flags(cmd)
	cmd.Flags().BoolVar(&yes, "yes", false, "do not ask first")
	return cmd
}

// projectEdit collects the options of the project command.
type projectEdit struct {
	rename, platform, url, status string
	addService, removeService     []string
	removePlatform                string
	notesFromInput, create        bool
}

func (a *App) projectCommand() *cobra.Command {
	var e projectEdit
	cmd := &cobra.Command{
		Use:   "project <name>",
		Short: "Edit a project's notes, services and deployments",
		Example: "  keyharbor project demo-shop --platform vercel --url https://demo-shop.example --status live\n" +
			"  keyharbor project demo-shop --add-service paystack --add-service clerk\n" +
			"  keyharbor project demo-shop --notes-stdin < notes.txt",
		Args: oneArg("project name"),
		RunE: func(cmd *cobra.Command, args []string) error { return a.editProject(cmd.Context(), args[0], e) },
	}
	f := cmd.Flags()
	f.StringVar(&e.platform, "platform", "", "add or update a deployment on this platform")
	f.StringVar(&e.url, "url", "", "link of the deployment given with --platform")
	f.StringVar(&e.status, "status", "", "status of the deployment given with --platform, such as live")
	f.StringVar(&e.removePlatform, "remove-platform", "", "remove all deployments on this platform")
	f.StringArrayVar(&e.addService, "add-service", nil, "add a service, such as clerk (repeatable)")
	f.StringArrayVar(&e.removeService, "remove-service", nil, "remove a service (repeatable)")
	f.BoolVar(&e.notesFromInput, "notes-stdin", false, "replace the notes with standard input")
	f.StringVar(&e.rename, "rename", "", "give the project a new name")
	f.BoolVar(&e.create, "create", false, "create the project without asking")
	return cmd
}

func (e projectEdit) check() error {
	if e.platform == "" && (e.url != "" || e.status != "") {
		return usagef("--url and --status describe a deployment, so they need --platform")
	}
	labels := append([]string{e.rename, e.platform, e.status, e.removePlatform}, append(e.addService, e.removeService...)...)
	for _, label := range labels {
		if label != "" && model.CheckLabel(label) != nil {
			return usagef("%v", model.ErrLabel)
		}
	}
	if e.url != "" && model.CheckURL(e.url) != nil {
		return usagef("%v", model.ErrURL)
	}
	if !e.notesFromInput && !e.create && strings.Join(labels, "") == "" {
		return usagef("nothing to change. To see the project, run 'keyharbor show'")
	}
	return nil
}

func (a *App) editProject(ctx context.Context, name string, e projectEdit) error {
	if err := e.check(); err != nil {
		return err
	}
	var notes string
	if e.notesFromInput {
		data, err := readInput(a.In)
		if err != nil {
			return err
		}
		if !utf8.Valid(data) {
			return errors.New("the notes are not UTF-8 text")
		}
		notes = strings.TrimSpace(string(data))
	}
	err := a.change(ctx, func(s *vault.Snapshot) (*model.Project, error) {
		p, err := a.findOrCreate(s, name, e.create)
		if err != nil {
			return nil, err
		}
		if e.platform != "" {
			p.SetDeployment(model.Deployment{Platform: e.platform, URL: e.url, Status: e.status})
		}
		if e.removePlatform != "" {
			p.Deployments = slices.DeleteFunc(p.Deployments, func(d model.Deployment) bool { return strings.EqualFold(d.Platform, e.removePlatform) })
		}
		for _, service := range e.addService {
			p.AddService(service)
		}
		for _, service := range e.removeService {
			p.Services = slices.DeleteFunc(p.Services, func(s string) bool { return strings.EqualFold(s, service) })
		}
		if e.notesFromInput {
			p.Notes = notes
		}
		if e.rename != "" {
			p.Name = e.rename
		}
		return p, nil
	})
	if err != nil {
		return err
	}
	a.say("Saved.")
	return nil
}
