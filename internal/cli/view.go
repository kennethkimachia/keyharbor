package cli

import (
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/kennethkimachia/keyharbor/internal/model"
	"github.com/kennethkimachia/keyharbor/internal/vault"
)

// mask has a fixed length, so it does not hint at the length of the value.
const mask = "********"

func (a *App) listCommand() *cobra.Command {
	var service, platform string
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List projects, never values",
		Args:  noArgs(noExtraArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			return a.read(cmd.Context(), func(_ *session, s *vault.Snapshot) error {
				w := table(a.Out)
				fmt.Fprintln(w, "PROJECT\tVARIABLES\tSERVICES\tPLATFORMS")
				shown := 0
				for _, p := range s.Projects() {
					if (service != "" && !p.HasService(service)) || (platform != "" && !p.HasPlatform(platform)) {
						continue
					}
					shown++
					var platforms []string
					for _, d := range p.Deployments {
						if !slices.Contains(platforms, d.Platform) {
							platforms = append(platforms, d.Platform)
						}
					}
					fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", p.Name, countVariables(p), orDash(p.Services), orDash(platforms))
				}
				if shown == 0 {
					a.say("No projects match.")
					return nil
				}
				return w.Flush()
			})
		},
	}
	cmd.Flags().StringVar(&service, "service", "", "only projects that use this service")
	cmd.Flags().StringVar(&platform, "platform", "", "only projects deployed on this platform")
	return cmd
}

func table(w io.Writer) *tabwriter.Writer { return tabwriter.NewWriter(w, 0, 0, 3, ' ', 0) }

func countVariables(p *model.Project) string {
	var parts []string
	for _, env := range model.Environments() {
		if n := len(p.Environments[env]); n > 0 {
			parts = append(parts, fmt.Sprintf("%s %d", env, n))
		}
	}
	return orDash(parts)
}

func orDash(items []string) string {
	if len(items) == 0 {
		return "-"
	}
	return strings.Join(items, ", ")
}

func (a *App) showCommand() *cobra.Command {
	var (
		only   string
		reveal bool
	)
	cmd := &cobra.Command{
		Use:   "show <project>",
		Short: "Show a project, with values hidden unless --reveal is given",
		Args:  oneArg("project name"),
		RunE: func(cmd *cobra.Command, args []string) error {
			envs := model.Environments()
			if only != "" {
				env, err := model.ParseEnvironment(only)
				if err != nil {
					return usagef("%v", err)
				}
				envs = []model.Environment{env}
			}
			if reveal && !a.OutIsTerminal {
				return errors.New("--reveal only works on a terminal, so that secrets do not end up in a file or log. Use 'keyharbor run' to pass them to a program, or 'keyharbor export' to write a file")
			}
			return a.read(cmd.Context(), func(_ *session, s *vault.Snapshot) error {
				p, err := find(s, args[0])
				if err != nil {
					return err
				}
				return a.showProject(p, envs, reveal)
			})
		},
	}
	cmd.Flags().StringVarP(&only, "env", "e", "", "only this environment")
	cmd.Flags().BoolVar(&reveal, "reveal", false, "show the values on screen")
	return cmd
}

func (a *App) showProject(p *model.Project, envs []model.Environment, reveal bool) error {
	fmt.Fprintf(a.Out, "%s\n", p.Name)
	fmt.Fprintf(a.Out, "Updated:  %s\n", date(p.UpdatedAt))
	fmt.Fprintf(a.Out, "Services: %s\n", orDash(p.Services))
	for _, d := range p.Deployments {
		fmt.Fprintf(a.Out, "Deployed: %s\n", strings.Join(slices.DeleteFunc([]string{d.Platform, d.URL, d.Status}, func(s string) bool { return s == "" }), ", "))
	}
	if p.Notes != "" {
		fmt.Fprintf(a.Out, "Notes:\n  %s\n", strings.ReplaceAll(printable(p.Notes), "\n", "\n  "))
	}
	for _, env := range envs {
		names := p.Names(env)
		if len(names) == 0 {
			continue
		}
		fmt.Fprintf(a.Out, "\n%s\n", env)
		w := table(a.Out)
		fmt.Fprintln(w, "  NAME\tVALUE\tSERVICE\tCREATED\tROTATED\tDASHBOARD")
		for _, name := range names {
			v := p.Environments[env][name]
			value := mask
			switch {
			case v.Value.Empty():
				value = "(empty)"
			case reveal:
				value = quoteUnprintable(v.Value.Reveal())
			}
			fmt.Fprintf(w, "  %s\t%s\t%s\t%s\t%s\t%s\n", name, value,
				orDash(nonEmpty(v.Service)), date(v.CreatedAt), date(v.RotatedAt), orDash(nonEmpty(v.DashboardURL)))
		}
		if err := w.Flush(); err != nil {
			return err
		}
	}
	return nil
}

func nonEmpty(s string) []string {
	if s == "" {
		return nil
	}
	return []string{s}
}

// quoteUnprintable shows line breaks and control characters as escapes, so a
// value cannot affect the terminal or the table.
func quoteUnprintable(s string) string {
	if printable(s) == s && !strings.Contains(s, "\n") {
		return s
	}
	return strconv.Quote(s)
}
