package cli

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/kennethkimachia/keyharbor/internal/model"
	"github.com/kennethkimachia/keyharbor/internal/vault"
)

// Exit codes a shell uses when a command cannot be started.
const (
	exitCannotRun = 126
	exitNotFound  = 127
)

func (a *App) runCommand() *cobra.Command {
	var (
		t     target
		allow []string
	)
	cmd := &cobra.Command{
		Use:   "run -p <project> -e <env> -- <command> [arguments]",
		Short: "Run a command with a project's variables",
		Long: "Runs a command with a project's variables added to its environment. Nothing is\n" +
			"written to disk. The command, everything it starts, and other programs you run\n" +
			"can read those variables while it is running.",
		Example: "  keyharbor run -p demo-shop -e development -- npm run dev",
		Args: func(cmd *cobra.Command, args []string) error {
			if cmd.ArgsLenAtDash() != 0 || len(args) == 0 {
				return usagef("put -- before the command to run, as in: keyharbor run -p demo -e development -- npm start")
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			env, err := t.environment()
			if err != nil {
				return err
			}
			// Look the program up before asking for a passphrase, and with the
			// user's own PATH, never one from the vault.
			path, err := exec.LookPath(args[0])
			if err == nil {
				path, err = filepath.Abs(path)
			}
			if errors.Is(err, os.ErrPermission) {
				return &exitError{exitCannotRun, errors.New("the command is not executable")}
			}
			if err != nil {
				return &exitError{exitNotFound, errors.New("the command was not found")}
			}

			var merged []string
			err = a.read(cmd.Context(), func(_ *session, s *vault.Snapshot) error {
				p, err := find(s, t.project)
				if err != nil {
					return err
				}
				vars := p.Environments[env]
				if len(vars) == 0 {
					a.say("Warning: %s has no variables for %s.", p.Name, env)
				}
				if refused := refusedNames(vars, allow); len(refused) > 0 {
					return errors.New("these variables can make programs load other code, so they were refused: " +
						strings.Join(refused, ", ") + ". If you put them there, allow each one with --allow <NAME>")
				}
				merged = mergeEnv(a.Environ(), vars)
				return nil
			})
			if err != nil {
				return err
			}
			a.BeforeExec()
			return execute(path, args, merged)
		},
	}
	t.flags(cmd)
	cmd.Flags().StringArrayVar(&allow, "allow", nil, "allow a variable that can change how programs start (repeatable)")
	return cmd
}

func refusedNames(vars map[string]model.Variable, allow []string) []string {
	var refused []string
	for name := range vars {
		if unsafeName(name) && !slices.Contains(allow, name) {
			refused = append(refused, name)
		}
	}
	slices.Sort(refused)
	return refused
}

// Variables that make common programs load code, change what they start, or
// send their traffic elsewhere. A tampered vault could use them to take over a
// machine, so "run" refuses them by default. The list cannot be complete.
var (
	unsafePrefixes = []string{"LD_", "DYLD_", "GIT_", "BASH_FUNC_", "NPM_CONFIG_"}
	unsafeNames    = []string{
		"PATH", "PATHEXT", "COMSPEC", "SYSTEMROOT", "WINDIR", "SHELL", "HOME", "USERPROFILE", "IFS", "ENV", "BASH_ENV", "ZDOTDIR",
		"SHELLOPTS", "BASHOPTS", "PS4", "PROMPT_COMMAND", "CDPATH", "GCONV_PATH", "LOCPATH",
		"NODE_OPTIONS", "NODE_PATH", "NODE_EXTRA_CA_CERTS", "NODE_TLS_REJECT_UNAUTHORIZED",
		"PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP", "PERL5LIB", "PERL5OPT", "PERL5DB", "RUBYLIB", "RUBYOPT",
		"JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS", "CLASSPATH", "PHPRC", "PHP_INI_SCAN_DIR", "GOFLAGS", "RUSTC_WRAPPER",
		"EDITOR", "VISUAL", "PAGER", "BROWSER", "LESSOPEN", "LESSCLOSE", "SSH_ASKPASS", "SUDO_ASKPASS",
		"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "SSL_CERT_FILE", "SSL_CERT_DIR", "OPENSSL_CONF", "OPENSSL_MODULES",
	}
)

func unsafeName(name string) bool {
	upper := strings.ToUpper(name)
	return slices.Contains(unsafeNames, upper) ||
		slices.ContainsFunc(unsafePrefixes, func(prefix string) bool { return strings.HasPrefix(upper, prefix) })
}

// mergeEnv returns base with the project's variables added. The project wins
// if both have the same name.
func mergeEnv(base []string, vars map[string]model.Variable) []string {
	same := func(a, b string) bool { return a == b }
	if runtime.GOOS == "windows" {
		same = strings.EqualFold
	}
	merged := slices.DeleteFunc(slices.Clone(base), func(entry string) bool {
		name, _, _ := strings.Cut(entry, "=")
		for key := range vars {
			if same(name, key) {
				return true
			}
		}
		return false
	})
	for name, v := range vars {
		merged = append(merged, name+"="+v.Value.Reveal())
	}
	return merged
}
