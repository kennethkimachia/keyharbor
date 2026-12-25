package cli

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/kennethkimachia/keyharbor/internal/gitx"
	"github.com/kennethkimachia/keyharbor/internal/prompt"
	"github.com/kennethkimachia/keyharbor/internal/secret"
)

const (
	pass     = "FAKE correct horse battery"
	fakeKey  = "FAKE_paystack_key_123"
	fakeMore = "FAKE_clerk_secret_456"
)

func TestMain(m *testing.M) {
	os.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	os.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	os.Setenv("GIT_TERMINAL_PROMPT", "0")
	os.Exit(m.Run())
}

// machine is a pretend computer with its own KeyHarbor files. Everything the
// commands print is kept, so tests can search it.
type machine struct {
	t       *testing.T
	home    string
	remote  string
	probe   gitx.Visibility
	term    *script
	printed bytes.Buffer
}

// script answers prompts. It keeps what the private screen showed apart from
// normal output, because the recovery key is allowed there and nowhere else.
type script struct {
	t       *testing.T
	answers []answer
	private string
	asked   []string
}

// answer is given to the next prompt, whose label must contain expect.
type answer struct{ expect, reply string }

func (s *script) next(label string) (string, error) {
	s.asked = append(s.asked, label)
	if len(s.answers) == 0 {
		s.t.Errorf("unexpected prompt: %q", label)
		return "", prompt.ErrNoTerminal
	}
	a := s.answers[0]
	s.answers = s.answers[1:]
	if !strings.Contains(label, a.expect) {
		s.t.Errorf("prompt %q, want one about %q", label, a.expect)
	}
	if fill, ok := fromSheet[a.reply]; ok {
		return fill(s.private), nil
	}
	return a.reply, nil
}

func (s *script) Hidden(label string) (secret.Value, error) {
	text, err := s.next(label)
	return secret.New(text), err
}

func (s *script) Line(label string) (string, error) { return s.next(label) }

func (s *script) Private(text secret.Value, then func() error) error {
	s.private = text.Reveal()
	return then()
}

// These replies are read from the recovery sheet, as the user would do.
const (
	theKey  = "<recovery key>"
	theCode = "<check code>"
)

var fromSheet = map[string]func(string) string{
	theKey:  regexp.MustCompile(`AGE-SECRET-KEY-PQ-1[A-Z0-9]+`).FindString,
	theCode: regexp.MustCompile(`[A-Z2-7]{5}(-[A-Z2-7]{5}){3}`).FindString,
}

func newMachine(t *testing.T, remote string) *machine {
	t.Helper()
	if remote == "" {
		remote = filepath.Join(t.TempDir(), "remote.git")
		if out, err := exec.Command("git", "init", "--quiet", "--bare", "--initial-branch=main", remote).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	return &machine{t: t, home: filepath.Join(t.TempDir(), "keyharbor"), remote: remote, probe: gitx.NotPublic, term: &script{t: t}}
}

// result is what one command printed and returned.
type result struct {
	out, err string
	code     int
}

func (m *machine) try(in string, answers []answer, args ...string) result {
	m.t.Helper()
	var out, errOut bytes.Buffer
	m.term.answers = answers
	app := &App{
		In: strings.NewReader(in), Out: io.MultiWriter(&out, &m.printed), Err: io.MultiWriter(&errOut, &m.printed),
		Term: m.term, Now: time.Now, WorkFactor: 4, Version: "test",
		Getenv:     func(name string) string { return map[string]string{"KEYHARBOR_HOME": m.home}[name] },
		Environ:    os.Environ,
		Probe:      func(context.Context, string) gitx.Visibility { return m.probe },
		BeforeExec: func() {},
	}
	code := app.Run(m.t.Context(), args)
	if len(m.term.answers) != 0 {
		m.t.Errorf("%q never asked about %q", args, m.term.answers[0].expect)
	}
	return result{out.String(), errOut.String(), code}
}

func (m *machine) run(answers []answer, args ...string) result {
	m.t.Helper()
	return m.input("", answers, args...)
}

func (m *machine) input(in string, answers []answer, args ...string) result {
	m.t.Helper()
	r := m.try(in, answers, args...)
	if r.code != 0 {
		m.t.Fatalf("%q exited with %d: %s%s", args, r.code, r.out, r.err)
	}
	return r
}

// unlock is the prompt every command that opens the vault starts with.
func unlock(more ...answer) []answer { return append([]answer{{"Passphrase", pass}}, more...) }

func (m *machine) init() {
	m.t.Helper()
	m.run([]answer{
		{"New passphrase", pass}, {"Repeat", pass}, {"Press Enter", ""}, {"recovery key", theKey}, {"check code", theCode},
	}, "init", "--remote", m.remote, "--device-name", "laptop")
}

func ready(t *testing.T) *machine {
	t.Helper()
	m := newMachine(t, "")
	m.init()
	return m
}

func (m *machine) set(name, value, project, env string) {
	m.t.Helper()
	m.run(unlock(answer{"Value for " + name, value}), "set", name, "-p", project, "-e", env, "--create")
}

func envFixture(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "vars")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func wantContains(t *testing.T, text string, parts ...string) {
	t.Helper()
	for _, part := range parts {
		if !strings.Contains(text, part) {
			t.Errorf("missing %q in:\n%s", part, text)
		}
	}
}

func TestImportListShow(t *testing.T) {
	t.Parallel()
	m := ready(t)
	file := envFixture(t, "PAYSTACK_KEY="+fakeKey+"\r\nEMPTY=\nHASH=abc#def\n")

	r := m.run(unlock(answer{"Create it?", "yes"}), "import", file, "-p", "demo-shop", "-e", "production", "--service", "paystack")
	wantContains(t, r.err, "3 added", "line 3: HASH contains an unquoted #", "still on your disk")
	m.run(unlock(), "project", "demo-shop", "--platform", "vercel", "--url", "https://demo-shop.example", "--status", "live")
	m.set("CLERK_KEY", fakeMore, "blog", "development")

	wantContains(t, m.run(unlock(), "list").out, "demo-shop", "production 3", "paystack", "vercel", "blog", "development 1")
	for flag, value := range map[string]string{"--service": "PAYSTACK", "--platform": "vercel"} {
		if out := m.run(unlock(), "list", flag, value).out; !strings.Contains(out, "demo-shop") || strings.Contains(out, "blog") {
			t.Errorf("%s did not filter:\n%s", flag, out)
		}
	}
	wantContains(t, m.run(unlock(), "list", "--service", "nothing").err, "No projects match")

	out := m.run(unlock(), "show", "demo-shop").out
	wantContains(t, out, "PAYSTACK_KEY", mask, "(empty)", "https://demo-shop.example, live")
	if strings.Contains(out, "FAKE") {
		t.Error("show printed a value without --reveal")
	}
}

func TestImportAsksBeforeReplacing(t *testing.T) {
	t.Parallel()
	m := ready(t)
	m.set("A", fakeKey, "demo", "preview")
	file := envFixture(t, "A="+fakeMore+"\nB=2\n")

	r := m.try("", unlock(answer{"Replace them?", "no"}), "import", file, "-p", "demo", "-e", "preview")
	if r.code != 1 || !strings.Contains(r.err, "cancelled") {
		t.Errorf("declining gave %d: %s", r.code, r.err)
	}
	if out := m.run(unlock(), "show", "demo").out; strings.Contains(out, "  B ") {
		t.Error("a declined import still added a variable")
	}
	wantContains(t, m.run(unlock(answer{"Replace them?", "yes"}), "import", file, "-p", "demo", "-e", "preview").err, "1 added, 1 updated")
	wantContains(t, m.run(unlock(), "import", file, "-p", "demo", "-e", "preview").err, "Nothing to do")
}

func TestSetFromInputAndUnset(t *testing.T) {
	t.Parallel()
	m := ready(t)
	key := "-----BEGIN FAKE KEY-----\nabc\n-----END FAKE KEY-----"
	m.input(key+"\n", unlock(), "set", "PEM", "-p", "demo", "-e", "preview", "--stdin", "--create")
	target := filepath.Join(t.TempDir(), "out")
	m.run(unlock(answer{"Write the file?", "export"}), "export", "-p", "demo", "-e", "preview", "-o", target)
	if data, _ := os.ReadFile(target); string(data) != "PEM='"+key+"'\n" {
		t.Error("a multiline value changed between set and export")
	}

	m.run(unlock(answer{"Remove PEM", "yes"}), "unset", "PEM", "-p", "demo", "-e", "preview")
	if r := m.try("", unlock(), "unset", "PEM", "-p", "demo", "-e", "preview"); r.code != 1 {
		t.Error("removing a missing variable should fail")
	}
}

func TestProjectDetails(t *testing.T) {
	t.Parallel()
	m := ready(t)
	m.input("Line one\nline two\n", unlock(), "project", "demo", "--create", "--notes-stdin", "--add-service", "clerk", "--platform", "vercel")
	m.run(unlock(), "project", "demo", "--rename", "demo-2", "--remove-platform", "Vercel")
	out := m.run(unlock(), "show", "demo-2").out
	wantContains(t, out, "Line one\n  line two", "clerk")
	if strings.Contains(out, "vercel") {
		t.Error("the platform was not removed")
	}
	if r := m.try("", nil, "project", "demo-2", "--url", "https://x.example"); r.code != 2 {
		t.Error("--url without --platform should be a usage error")
	}
}

func TestRevealNeedsATerminal(t *testing.T) {
	t.Parallel()
	m := ready(t)
	m.set("A", fakeKey, "demo", "preview")
	if r := m.try("", nil, "show", "demo", "--reveal"); r.code != 1 || !strings.Contains(r.err, "only works on a terminal") {
		t.Errorf("got %d: %s", r.code, r.err)
	}
}

func TestExport(t *testing.T) {
	t.Parallel()
	m := ready(t)
	m.set("A", fakeKey, "demo", "development")
	repo := t.TempDir()
	if out, err := exec.Command("git", "init", "--quiet", repo).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	path := filepath.Join(repo, ".env.local")
	export := func(answers []answer, extra ...string) result {
		return m.try("", answers, append([]string{"export", "-p", "demo", "-e", "development", "-o", path}, extra...)...)
	}

	if r := export(nil); r.code != 1 || !strings.Contains(r.err, ".gitignore") {
		t.Errorf("a tracked path was accepted: %s", r.err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".gitignore"), []byte(".env.local\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := export(unlock(answer{"Write the file?", "y"})); r.code != 1 {
		t.Error("anything but the exact word should cancel")
	}
	if _, err := os.Stat(path); err == nil {
		t.Fatal("a cancelled export wrote a file")
	}
	r := export(unlock(answer{"Write the file?", "export"}))
	if r.code != 0 {
		t.Fatal(r.err)
	}
	wantContains(t, r.err, "PLAIN TEXT")
	info, err := os.Stat(path)
	if err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0o600) {
		t.Errorf("mode %v, %v", info.Mode(), err)
	}
	if data, _ := os.ReadFile(path); string(data) != "A="+fakeKey+"\n" {
		t.Error("the exported content is wrong")
	}
	if r := export(nil); r.code != 1 || !strings.Contains(r.err, "--force") {
		t.Error("an existing file was replaced without --force")
	}
	if r := export(unlock(answer{"Write the file?", "export"}), "--force"); r.code != 0 {
		t.Error(r.err)
	}
	if left, _ := filepath.Glob(filepath.Join(repo, ".keyharbor-*")); len(left) > 0 {
		t.Errorf("temporary files were left behind: %v", left)
	}
}

func TestInitRefusals(t *testing.T) {
	t.Parallel()
	m := newMachine(t, "")
	args := []string{"init", "--remote", m.remote, "--device-name", "laptop"}

	m.probe = gitx.Public
	if r := m.try("", nil, args...); r.code != 1 || !strings.Contains(r.err, "anyone on the internet") {
		t.Errorf("a public remote gave %d: %s", r.code, r.err)
	}
	m.probe = gitx.Unknown
	short := answer{"New passphrase", "short"}
	if r := m.try("", []answer{short, short, short}, args...); r.code != 1 || !strings.Contains(r.err, "could not check whether") {
		t.Errorf("weak passphrases gave %d: %s", r.code, r.err)
	}

	attempt := []answer{{"Press Enter", ""}, {"recovery key", "not the right key"}, {"check code", theCode}}
	answers := append([]answer{{"New passphrase", pass}, {"Repeat", pass}}, append(append(attempt, attempt...), attempt...)...)
	if r := m.try("", answers, args...); r.code != 1 || !strings.Contains(r.err, "no vault was created") {
		t.Errorf("an unconfirmed recovery key gave %d: %s", r.code, r.err)
	}
	if _, err := os.Stat(m.home); err == nil {
		t.Error("a failed init left local files")
	}
	if r := m.try("", nil, "init", "--remote", "https://FAKEtoken@github.com/demo/vault"); r.code != 2 || strings.Contains(r.err, "FAKEtoken") {
		t.Errorf("a token in the address gave %d: %s", r.code, r.err)
	}

	m.init()
	if r := m.try("", nil, args...); r.code != 1 || !strings.Contains(r.err, "already set up") {
		t.Errorf("a second init gave %d: %s", r.code, r.err)
	}
}

func TestInitReconnectsAKnownDevice(t *testing.T) {
	t.Parallel()
	m := ready(t)
	m.set("A", fakeKey, "demo", "preview")
	if err := os.RemoveAll(filepath.Join(m.home, "vault.git")); err != nil {
		t.Fatal(err)
	}
	m.run(unlock(), "init", "--remote", m.remote)
	wantContains(t, m.run(unlock(), "list").out, "demo")
}

func TestPublicVaultIsNotPushedTo(t *testing.T) {
	t.Parallel()
	m := ready(t)
	m.probe = gitx.Public
	for _, args := range [][]string{{"set", "A", "-p", "demo", "-e", "preview", "--create"}, {"sync"}} {
		if r := m.try("", unlock(), args...); r.code != 1 || !strings.Contains(r.err, "anyone on the internet") {
			t.Errorf("%q gave %d: %s", args, r.code, r.err)
		}
	}
	if r := m.try("", unlock(), "doctor"); r.code != 1 || !strings.Contains(r.out, "FAIL  The vault repository is PUBLIC") {
		t.Errorf("doctor gave %d: %s", r.code, r.out)
	}
}

func TestSecondDevice(t *testing.T) {
	t.Parallel()
	laptop := ready(t)
	laptop.set("A", fakeKey, "demo", "preview")

	desktop := newMachine(t, laptop.remote)
	desktop.term.private = laptop.term.private
	r := desktop.run([]answer{
		{"Recovery key", theKey}, {"Check code", theCode}, {"New passphrase", pass}, {"Repeat", pass}, {"Type keep", "keep"},
	}, "restore", "--remote", laptop.remote, "--device-name", "desktop")
	fingerprint := regexp.MustCompile(`[0-9a-f]{4}(-[0-9a-f]{4}){7}`).FindAllString(r.err, -1)
	if len(fingerprint) != 2 {
		t.Fatalf("want two fingerprints, got %q", fingerprint)
	}

	r = laptop.try("", unlock(answer{"Accept these changes?", "yes"}), "sync")
	if r.code != 1 || !strings.Contains(r.err, "do not match") {
		t.Errorf("declining gave %d: %s", r.code, r.err)
	}
	r = laptop.run(unlock(answer{"Accept these changes?", "trust"}), "sync")
	wantContains(t, r.err, "New key:     desktop (device)", fingerprint[1])

	desktop.set("B", fakeMore, "demo", "preview")
	r = laptop.run(unlock(), "sync")
	wantContains(t, r.err, "demo changed", "added     preview      B")
	wantContains(t, laptop.run(unlock(), "doctor").out, "<- this device", "desktop", "recovery key")
}

func TestSigningFromTheCommandLine(t *testing.T) {
	t.Parallel()
	key := filepath.Join(t.TempDir(), "key")
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key).CombinedOutput(); err != nil {
		t.Skipf("ssh-keygen is not available: %v %s", err, out)
	}
	m := ready(t)
	if r := m.try("", unlock(), "sync", "--trust-signer", key+".pub"); r.code != 1 || !strings.Contains(r.err, "--signing-key") {
		t.Errorf("trusting a signer with signing off gave %d: %s", r.code, r.err)
	}
	m.run(unlock(), "sync", "--signing-key", key)
	m.set("A", fakeKey, "demo", "preview")
	out, err := exec.Command("git", "--git-dir="+m.remote, "cat-file", "commit", "main").Output()
	if err != nil || !strings.Contains(string(out), "BEGIN SSH SIGNATURE") {
		t.Errorf("the commit is not signed: %v", err)
	}
	wantContains(t, m.run(unlock(), "doctor").out, "Commits must be signed by one of 1 trusted key")
}

func TestExportThroughASymlinkedFolder(t *testing.T) {
	t.Parallel()
	m := ready(t)
	m.set("A", fakeKey, "demo", "preview")
	repo, link := t.TempDir(), filepath.Join(t.TempDir(), "link")
	if out, err := exec.Command("git", "init", "--quiet", repo).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if err := os.Symlink(repo, link); err != nil {
		t.Skip("symlinks are not available")
	}
	args := []string{"export", "-p", "demo", "-e", "preview", "-o", filepath.Join(link, "secrets.txt")}
	if r := m.try("", nil, args...); r.code != 1 || !strings.Contains(r.err, ".gitignore") {
		t.Errorf("a tracked path behind a symlink gave %d: %s", r.code, r.err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".gitignore"), []byte("secrets.txt\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	m.run(unlock(answer{"Write the file?", "export"}), args...)
}

func TestDoctorFindsProblems(t *testing.T) {
	t.Parallel()
	m := ready(t)
	if out := m.run(unlock(), "doctor").out; strings.Contains(out, "FAIL") {
		t.Errorf("a healthy setup has failures:\n%s", out)
	}
	if runtime.GOOS == "windows" {
		return
	}
	identity := filepath.Join(m.home, "identity.age")
	if err := os.Chmod(identity, 0o644); err != nil {
		t.Fatal(err)
	}
	r := m.try("", nil, "doctor", "--no-unlock")
	if r.code != 1 {
		t.Error("loose permissions did not fail the check")
	}
	wantContains(t, r.out, "FAIL", "chmod 600")
	if r := m.try("", unlock(), "list"); r.code != 1 || !strings.Contains(r.err, "chmod 600") {
		t.Errorf("a readable key file was used: %s", r.err)
	}
}

func TestRunRefusesNamesThatLoadCode(t *testing.T) {
	t.Parallel()
	m := ready(t)
	m.set("LD_PRELOAD", "/tmp/FAKE.so", "demo", "preview")
	git, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	r := m.try("", unlock(), "run", "-p", "demo", "-e", "preview", "--", git, "version")
	if r.code != 1 || !strings.Contains(r.err, "LD_PRELOAD") || strings.Contains(r.err, "FAKE.so") {
		t.Errorf("got %d: %s", r.code, r.err)
	}
	for name, want := range map[string]bool{"node_options": true, "GIT_SSH_COMMAND": true, "npm_config_x": true, "PAYSTACK_KEY": false, "DATABASE_URL": false, "PATHS": false} {
		if unsafeName(name) != want {
			t.Errorf("unsafeName(%s) = %v", name, !want)
		}
	}
	if r := m.try("", nil, "run", "-p", "demo", "-e", "preview", "--", "keyharbor-no-such-program"); r.code != exitNotFound {
		t.Errorf("a missing program gave %d", r.code)
	}
	if r := m.try("", nil, "run", "-p", "demo", "-e", "preview", "git", "version"); r.code != 2 {
		t.Errorf("a missing -- gave %d", r.code)
	}
}

// TestSecretsNeverLeak runs every command, with good and bad input, and then
// searches everything KeyHarbor printed or stored for the secrets involved.
func TestSecretsNeverLeak(t *testing.T) {
	t.Parallel()
	m := ready(t)
	target := []string{"-p", "demo", "-e", "production"}
	with := func(args ...string) []string { return append(args, target...) }
	file := envFixture(t, "PAYSTACK_KEY="+fakeKey+"\nREF=${FAKE_clerk_secret_456}#x\nPAYSTACK_KEY="+fakeKey+"\n")
	broken := envFixture(t, "A=1\n"+fakeKey+"\n")
	noEquals := envFixture(t, "KEY "+fakeKey+"\n")
	unclosed := envFixture(t, "A=\""+fakeKey+"\n")
	exported := filepath.Join(t.TempDir(), "exported")

	// Commands that work.
	m.run(unlock(), with("import", file, "--create")...)
	m.run(unlock(answer{"Value for", fakeMore}), with("set", "CLERK_KEY", "--service", "clerk")...)
	m.input(fakeMore+"x", unlock(), with("set", "CLERK_KEY", "--stdin")...)
	m.run(unlock(), "project", "demo", "--platform", "vercel")
	m.run(unlock(), "list")
	m.run(unlock(), "show", "demo")
	m.run(unlock(), "sync")
	m.run(unlock(), "doctor")
	m.run(unlock(answer{"Write the file?", "export"}), with("export", "-o", exported)...)
	m.run(unlock(answer{"Remove", "yes"}), with("unset", "REF")...)

	// Commands that fail, including secrets typed where they do not belong.
	wrongPass := []answer{{"Passphrase", fakeKey}}
	missing := filepath.Join(t.TempDir(), "missing")
	for _, c := range []struct {
		in      string
		answers []answer
		args    []string
	}{
		{"", nil, []string{fakeKey}},
		{"", nil, []string{"--" + fakeKey}},
		{"", nil, []string{"list", fakeKey}},
		{"", nil, with("set", "KEY="+fakeKey)},
		{"", nil, with("set", "KEY", fakeKey)},
		{"", nil, with("set", "KEY", "--stdin="+fakeKey)},
		{"", nil, with("set", "KEY", "--value", fakeKey)},
		{"", nil, with("set", "9"+fakeKey)},
		{"", nil, with("set", "KEY", "--dashboard-url", "https://u:"+fakeKey+"@example.com")},
		{"", nil, []string{"set", "KEY", "-p", "demo", "-e", fakeKey}},
		{"", nil, with("import", broken)},
		{"", nil, with("import", noEquals)},
		{"", nil, with("import", unclosed)},
		{fakeKey, nil, with("import", "-")},
		{fakeKey + "\x00", nil, with("set", "KEY", "--stdin")},
		{"", wrongPass, []string{"list"}},
		{"", nil, with("import", missing)},
		{"", nil, []string{"restore", "--remote", "https://" + fakeKey + "@example.com/x"}},
	} {
		if r := m.try(c.in, c.answers, c.args...); r.code == 0 {
			t.Errorf("%q should have failed", c.args[0])
		}
	}

	// A damaged vault and an unreachable remote.
	if err := os.Rename(m.remote, m.remote+".gone"); err != nil {
		t.Fatal(err)
	}
	m.try("", unlock(), "sync")
	if err := os.Rename(m.remote+".gone", m.remote); err != nil {
		t.Fatal(err)
	}

	secrets := map[string]string{
		"the paystack value": fakeKey, "the clerk value": fakeMore, "the passphrase": pass,
		"the recovery key": fromSheet[theKey](m.term.private),
	}
	places := map[string]string{"printed output": m.printed.String(), "prompts": strings.Join(m.term.asked, "\n")}
	for _, root := range []string{m.home, m.remote} {
		collect(t, root, places)
	}
	for _, repo := range []string{m.remote, filepath.Join(m.home, "vault.git")} {
		places["git objects in "+repo] = gitObjects(t, repo)
	}
	for what, value := range secrets {
		if value == "" {
			t.Fatalf("%s is empty, so this test proves nothing", what)
		}
		for where, content := range places {
			if form := findForm(content, value); form != "" {
				t.Errorf("%s appears in %s (%s)", what, where, form)
			}
		}
	}

	// Make sure the search itself works: the exported file must match.
	data, err := os.ReadFile(exported)
	if err != nil || findForm(string(data), fakeKey) == "" {
		t.Errorf("the search did not find a secret where there is one: %v", err)
	}
	// Names must be hidden in the remote too, though not in the output.
	for _, name := range []string{"PAYSTACK_KEY", "demo", "clerk", "vercel", "laptop"} {
		if strings.Contains(places["git objects in "+m.remote], name) {
			t.Errorf("the remote contains the name %q", name)
		}
	}
}

func collect(t *testing.T, root string, into map[string]string) {
	t.Helper()
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		into[path] = path + "\n" + string(data)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

// gitObjects returns every object in a repository, uncompressed, including
// ones that nothing refers to any more.
func gitObjects(t *testing.T, repo string) string {
	t.Helper()
	out, err := exec.Command("git", "--git-dir="+repo, "cat-file", "--batch", "--batch-all-objects").Output()
	if err != nil || len(out) == 0 {
		t.Fatalf("reading objects: %d bytes, %v", len(out), err)
	}
	return string(out)
}

// findForm looks for a secret as plain text and in common encodings.
func findForm(content, value string) string {
	lower := strings.ToLower(content)
	for form, text := range map[string]string{
		"plain": value, "hex": hex.EncodeToString([]byte(value)), "url": url.QueryEscape(value),
		// Dropping the ends makes these match at any alignment that starts here.
		"base64": base64.RawStdEncoding.EncodeToString([]byte(value))[:len(value)],
	} {
		if strings.Contains(lower, strings.ToLower(text)) {
			return form
		}
	}
	return ""
}
