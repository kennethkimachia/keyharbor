package vault

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kennethkimachia/keyharbor/internal/crypt"
	"github.com/kennethkimachia/keyharbor/internal/gitx"
	"github.com/kennethkimachia/keyharbor/internal/local"
	"github.com/kennethkimachia/keyharbor/internal/model"
	"github.com/kennethkimachia/keyharbor/internal/secret"
	"github.com/kennethkimachia/keyharbor/internal/trust"
)

const fakeValue = "FAKE_paystack_key_123"

var passphrase = secret.New("FAKE correct horse battery")

func TestMain(m *testing.M) {
	os.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	os.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	os.Setenv("GIT_TERMINAL_PROMPT", "0")
	os.Exit(m.Run())
}

func git(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command("git", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("git %q: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func newRemote(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "remote.git")
	git(t, "init", "--quiet", "--bare", "--initial-branch=main", dir)
	return dir
}

func newHome(t *testing.T) local.Home {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "keyharbor")
	h, err := local.Locate(func(string) string { return dir })
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func setup(remote, name string) Setup {
	return Setup{Remote: remote, DeviceName: name, Passphrase: passphrase, WorkFactor: 4, Now: time.Now}
}

func create(t *testing.T) (v *Vault, sheet RecoverySheet, remote string) {
	t.Helper()
	remote = newRemote(t)
	v, err := Create(t.Context(), newHome(t), setup(remote, "laptop"), func(s RecoverySheet) error {
		sheet = s
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return v, sheet, remote
}

func keepAll(k []trust.Key) ([]trust.Key, error) { return k, nil }
func keepNone([]trust.Key) ([]trust.Key, error)  { return nil, nil }
func trustAll(trust.Change) error                { return nil }
func trustNone(trust.Change) error               { return ErrUntrusted }

func save(t *testing.T, v *Vault, project, name, value string) {
	t.Helper()
	if _, err := v.Pull(t.Context(), trustNone); err != nil {
		t.Fatalf("Pull before Save: %v", err)
	}
	p := v.Current().Find(project)
	if p == nil {
		var err error
		if p, err = model.NewProject(project); err != nil {
			t.Fatal(err)
		}
	}
	p.Set(model.Production, name, model.Variable{Value: secret.New(value)}, time.Now())
	if err := v.Save(t.Context(), p); err != nil {
		t.Fatalf("Save: %v", err)
	}
}

func value(t *testing.T, v *Vault, project, name string) string {
	t.Helper()
	s, err := v.Load(t.Context())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	p := s.Find(project)
	if p == nil {
		t.Fatalf("project %s is missing", project)
	}
	return p.Environments[model.Production][name].Value.Reveal()
}

// attacker controls the remote but has no key. It edits the vault with plain
// git, exactly as someone with access to the repository could.
type attacker struct {
	t    *testing.T
	dir  string
	repo *gitx.Repo
}

func attack(t *testing.T, remote string) attacker {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "attacker.git")
	repo, err := gitx.Init(t.Context(), dir, remote)
	if err != nil {
		t.Fatal(err)
	}
	return attacker{t, dir, repo}
}

func (a attacker) head() (string, gitx.Tree) {
	a.t.Helper()
	commit, err := a.repo.Fetch(a.t.Context())
	if err != nil {
		a.t.Fatal(err)
	}
	tree, err := a.repo.Tree(a.t.Context(), commit)
	if err != nil {
		a.t.Fatal(err)
	}
	return commit, tree
}

func (a attacker) read(tree gitx.Tree, path string) []byte {
	a.t.Helper()
	files, err := a.repo.Read(a.t.Context(), tree, []string{path})
	if err != nil {
		a.t.Fatal(err)
	}
	return files[path]
}

func (a attacker) push(changed map[string][]byte) {
	a.t.Helper()
	parent, tree := a.head()
	commit, err := a.repo.Commit(a.t.Context(), tree, changed, parent, "")
	if err != nil {
		a.t.Fatal(err)
	}
	if err := a.repo.Push(a.t.Context(), commit); err != nil {
		a.t.Fatal(err)
	}
}

func (a attacker) forcePush(commit string) {
	a.t.Helper()
	git(a.t, "--git-dir="+a.dir, "push", "--quiet", "--force", "origin", commit+":refs/heads/main")
}

func projectPaths(tree gitx.Tree) []string {
	var paths []string
	for path := range tree {
		if strings.HasPrefix(path, projectDir) {
			paths = append(paths, path)
		}
	}
	slices.Sort(paths)
	return paths
}

func TestSaveAndLoad(t *testing.T) {
	t.Parallel()
	v, _, remote := create(t)
	save(t, v, "demo-shop", "PAYSTACK_KEY", fakeValue)

	reopened, err := Unlock(v.home, passphrase, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if got := value(t, reopened, "Demo-Shop", "PAYSTACK_KEY"); got != fakeValue {
		t.Error("the stored value changed")
	}
	if _, err := Unlock(v.home, secret.New("FAKE wrong"), time.Now); !errors.Is(err, crypt.ErrWrongPassphrase) {
		t.Errorf("wrong passphrase: %v", err)
	}

	// Nothing readable may reach the remote, not even names or sizes.
	a := attack(t, remote)
	commit, tree := a.head()
	log := git(t, "--git-dir="+a.dir, "log", "-p", "--text", commit)
	for path := range tree {
		log += path + string(a.read(tree, path))
	}
	for _, leak := range []string{fakeValue, "PAYSTACK", "demo-shop", "laptop", "production", "age1pq", v.creds.token.Reveal(), v.creds.vaultID} {
		if strings.Contains(strings.ToLower(log), strings.ToLower(leak)) {
			t.Errorf("the remote contains %q in plain text", leak)
		}
	}
}

func TestFileSizesDoNotRevealContent(t *testing.T) {
	t.Parallel()
	v, _, remote := create(t)
	save(t, v, "small", "A", "x")
	save(t, v, "large", "A", strings.Repeat("x", 2000))
	a := attack(t, remote)
	_, tree := a.head()
	paths := projectPaths(tree)
	if one, two := len(a.read(tree, paths[0])), len(a.read(tree, paths[1])); one != two {
		t.Errorf("sizes %d and %d tell the projects apart", one, two)
	}
}

func TestCreateLeavesNothingBehindWhenCancelled(t *testing.T) {
	t.Parallel()
	remote, home := newRemote(t), newHome(t)
	_, err := Create(t.Context(), home, setup(remote, "laptop"), func(RecoverySheet) error { return errors.New("no") })
	if err == nil || home.Exists() {
		t.Errorf("err = %v, home exists = %v", err, home.Exists())
	}
	if left, _ := os.ReadDir(filepath.Dir(home.Dir())); len(left) != 0 {
		t.Errorf("found leftovers: %v", left)
	}
	if n, err := gitx.Refs(t.Context(), remote); n != 0 || err != nil {
		t.Errorf("the remote has %d refs, %v", n, err)
	}
}

func TestCreateRefusesARemoteWithContent(t *testing.T) {
	t.Parallel()
	_, _, remote := create(t)
	if _, err := Create(t.Context(), newHome(t), setup(remote, "x"), nil); !errors.Is(err, ErrRemoteInUse) {
		t.Errorf("got %v, want ErrRemoteInUse", err)
	}
}

func TestRecoveryKeyIsNeverWrittenToDisk(t *testing.T) {
	t.Parallel()
	v, sheet, remote := create(t)
	save(t, v, "demo-shop", "A", "x")
	for _, root := range []string{v.home.Dir(), remote} {
		err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			data, err := os.ReadFile(path)
			if bytes.Contains(data, []byte("AGE-SECRET-KEY")) || bytes.Contains(data, []byte(sheet.Key.Reveal())) {
				t.Errorf("%s holds a private key in plain text", path)
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestRestore(t *testing.T) {
	t.Parallel()
	old, sheet, remote := create(t)
	save(t, old, "demo-shop", "PAYSTACK_KEY", fakeValue)

	home := newHome(t)
	code := strings.ToLower(strings.ReplaceAll(sheet.CheckCode, "-", " "))
	v, err := Restore(t.Context(), home, setup(remote, "new-laptop"), sheet.Key, code, keepNone)
	if err != nil {
		t.Fatal(err)
	}
	if got := value(t, v, "demo-shop", "PAYSTACK_KEY"); got != fakeValue {
		t.Error("the restored value is different")
	}
	save(t, v, "demo-shop", "NEW", "FAKE_new")

	// The old device was not kept, so it must be locked out and told so.
	if _, err := old.Pull(t.Context(), trustAll); !errors.Is(err, ErrLockedOut) {
		t.Errorf("old device: got %v, want ErrLockedOut", err)
	}
	// The same sheet must keep working for the next restore.
	if _, err := Restore(t.Context(), newHome(t), setup(remote, "third"), sheet.Key, sheet.CheckCode, keepAll); err != nil {
		t.Errorf("second restore: %v", err)
	}
}

func TestRestoreRefusesWrongInput(t *testing.T) {
	t.Parallel()
	v, sheet, remote := create(t)
	save(t, v, "demo-shop", "A", "x")
	stranger, err := crypt.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	before, _ := attack(t, remote).head()
	for name, try := range map[string]struct {
		key  secret.Value
		code string
	}{
		"another key":   {stranger.Secret(), sheet.CheckCode},
		"malformed key": {secret.New("AGE-SECRET-KEY-PQ-1FAKE"), sheet.CheckCode},
		"wrong code":    {sheet.Key, "AAAAA-AAAAA-AAAAA-AAAAA"},
		"empty code":    {sheet.Key, ""},
	} {
		home := newHome(t)
		_, err := Restore(t.Context(), home, setup(remote, "x"), try.key, try.code, keepNone)
		if err == nil || home.Exists() {
			t.Errorf("%s: err = %v, home exists = %v", name, err, home.Exists())
		}
		if err != nil && strings.Contains(err.Error(), "SECRET-KEY-PQ-1FAKE") {
			t.Errorf("%s: the error quotes the key", name)
		}
	}
	if after, _ := attack(t, remote).head(); after != before {
		t.Error("a failed restore changed the remote")
	}
}

func TestNewDeviceNeedsApproval(t *testing.T) {
	t.Parallel()
	first, sheet, remote := create(t)
	save(t, first, "demo-shop", "A", "FAKE_a")
	second, err := Restore(t.Context(), newHome(t), setup(remote, "desktop"), sheet.Key, sheet.CheckCode, keepAll)
	if err != nil {
		t.Fatal(err)
	}

	pinned := first.state.Commit
	var shown trust.Change
	_, err = first.Pull(t.Context(), func(c trust.Change) error { shown = c; return ErrUntrusted })
	if !errors.Is(err, ErrUntrusted) || first.state.Commit != pinned {
		t.Fatalf("after declining: err = %v, commit moved = %v", err, first.state.Commit != pinned)
	}
	if len(shown.Added) != 1 || shown.Added[0].Fingerprint() != second.Self().Fingerprint() || len(shown.Removed) != 0 {
		t.Errorf("the user was shown %+v", shown)
	}
	if len(first.state.Trusted) != 2 {
		t.Error("a declined key was pinned")
	}

	if _, err := first.Pull(t.Context(), trustAll); err != nil {
		t.Fatal(err)
	}
	save(t, first, "demo-shop", "B", "FAKE_b")
	if _, err := second.Pull(t.Context(), trustNone); err != nil {
		t.Fatal(err)
	}
	if got := value(t, second, "demo-shop", "B"); got != "FAKE_b" {
		t.Error("the second device cannot read what the first one saved")
	}
}

func TestPullReportsNamesOnly(t *testing.T) {
	t.Parallel()
	first, sheet, remote := create(t)
	save(t, first, "demo-shop", "A", "FAKE_a")
	second, err := Restore(t.Context(), newHome(t), setup(remote, "desktop"), sheet.Key, sheet.CheckCode, keepAll)
	if err != nil {
		t.Fatal(err)
	}
	save(t, second, "demo-shop", "A", "FAKE_changed")
	save(t, second, "blog", "B", "FAKE_b")

	pulled, err := first.Pull(t.Context(), trustAll)
	if err != nil {
		t.Fatal(err)
	}
	if len(pulled.Projects) != 2 || pulled.Projects[0].Name != "blog" || pulled.Projects[1].Variables[0].Kind != model.Updated {
		t.Errorf("got %+v", pulled.Projects)
	}
	if report, _ := json.Marshal(pulled); bytes.Contains(report, []byte("FAKE")) {
		t.Error("the report contains a value")
	}
	if pulled, err = first.Pull(t.Context(), trustNone); err != nil || !pulled.UpToDate {
		t.Errorf("second pull: %+v, %v", pulled, err)
	}
}

func TestRemoteAttacksAreRefused(t *testing.T) {
	t.Parallel()
	type scene struct {
		v     *Vault
		a     attacker
		paths []string
		tree  gitx.Tree
		old   gitx.Tree
	}
	mine, err := crypt.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}

	// forge builds files with everything an attacker could learn if public keys
	// leaked, but without the token, which exists only inside encrypted files.
	forge := func(s scene, kind string, body any) []byte {
		data, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		to, err := trust.Recipients(s.v.state.Trusted)
		if err != nil {
			t.Fatal(err)
		}
		c := credentials{vaultID: s.v.creds.vaultID, token: newToken()}
		sealed, err := c.seal(kind, data, to)
		if err != nil {
			t.Fatal(err)
		}
		return sealed
	}

	tests := map[string]struct {
		attack func(s scene)
		want   error
	}{
		"untrusted recipient added to the vault": {func(s scene) {
			m := manifest{Schema: 1, Revision: 99, Projects: map[string]string{}, Keys: append(slices.Clone(s.v.state.Trusted),
				trust.Key{Role: trust.Device, Name: "laptop", Recipient: mine.Recipient().String()})}
			for _, path := range s.paths {
				id := strings.TrimSuffix(strings.TrimPrefix(path, projectDir), encryptedExt)
				m.Projects[id] = hash(s.a.read(s.tree, path))
			}
			s.a.push(map[string][]byte{manifestPath: forge(s, kindManifest, m)})
		}, ErrTampered},
		"forged project": {func(s scene) {
			s.a.push(map[string][]byte{s.paths[0]: forge(s, kindProject, map[string]any{"schema": 1})})
		}, ErrTampered},
		"files swapped": {func(s scene) {
			s.a.push(map[string][]byte{s.paths[0]: s.a.read(s.tree, s.paths[1]), s.paths[1]: s.a.read(s.tree, s.paths[0])})
		}, ErrTampered},
		"project deleted": {func(s scene) {
			s.a.push(map[string][]byte{s.paths[0]: nil})
		}, ErrTampered},
		"project copied": {func(s scene) {
			s.a.push(map[string][]byte{projectPath(model.NewID()): s.a.read(s.tree, s.paths[0])})
		}, ErrTampered},
		"unexpected file": {func(s scene) {
			s.a.push(map[string][]byte{".gitattributes": []byte("* filter=x\n")})
		}, ErrTampered},
		"one project rolled back": {func(s scene) {
			for _, path := range s.paths {
				if s.old[path] != "" && s.old[path] != s.tree[path] {
					s.a.push(map[string][]byte{path: s.a.read(s.old, path)})
					return
				}
			}
			t.Fatal("no project changed between the two versions")
		}, ErrTampered},
		"whole vault rolled back in a new commit": {func(s scene) {
			changed := map[string][]byte{}
			for path := range s.tree {
				changed[path] = nil
			}
			for path := range s.old {
				changed[path] = s.a.read(s.old, path)
			}
			s.a.push(changed)
		}, ErrRolledBack},
		"one byte changed": {func(s scene) {
			data := bytes.Clone(s.a.read(s.tree, s.paths[0]))
			data[len(data)-1] ^= 1
			s.a.push(map[string][]byte{s.paths[0]: data})
		}, ErrTampered},
		"manifest cut short": {func(s scene) {
			data := s.a.read(s.tree, manifestPath)
			s.a.push(map[string][]byte{manifestPath: data[:len(data)-1]})
		}, crypt.ErrDamaged},
		"manifest for another key": {func(s scene) {
			sealed, err := crypt.Encrypt([]byte("{}"), []crypt.Recipient{mine.Recipient()})
			if err != nil {
				t.Fatal(err)
			}
			s.a.push(map[string][]byte{manifestPath: sealed})
		}, ErrLockedOut},
		"branch moved back": {func(s scene) {
			commit, _ := s.a.head()
			s.a.forcePush(git(t, "--git-dir="+s.a.dir, "rev-parse", commit+"~1"))
		}, ErrRolledBack},
		"history rewritten": {func(s scene) {
			commit, tree := s.a.head()
			parent := git(t, "--git-dir="+s.a.dir, "rev-parse", commit+"~1")
			other, err := s.a.repo.Commit(t.Context(), tree, nil, parent, "")
			if err != nil {
				t.Fatal(err)
			}
			if other == commit { // Same second, same content: make it differ.
				other, err = s.a.repo.Commit(t.Context(), tree, map[string][]byte{"x": []byte("x")}, parent, "")
				if err != nil {
					t.Fatal(err)
				}
			}
			s.a.forcePush(other)
		}, ErrDiverged},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			v, _, remote := create(t)
			save(t, v, "demo-shop", "A", "FAKE_a")
			save(t, v, "blog", "A", "FAKE_a")
			s := scene{v: v, a: attack(t, remote)}
			_, s.old = s.a.head()
			save(t, v, "blog", "A", "FAKE_b")
			_, s.tree = s.a.head()
			s.paths = projectPaths(s.tree)
			pinned := v.state.Commit

			tt.attack(s)
			_, err := v.Pull(t.Context(), func(trust.Change) error {
				t.Error("the user was asked to trust a forged change")
				return nil
			})
			if !errors.Is(err, tt.want) {
				t.Errorf("got %v, want %v", err, tt.want)
			}
			if reopened, err := Unlock(v.home, passphrase, time.Now); err != nil || reopened.state.Commit != pinned {
				t.Errorf("the pinned version changed, or the device broke: %v", err)
			}
			if got := value(t, v, "blog", "A"); got != "FAKE_b" {
				t.Error("the local copy changed")
			}
		})
	}
}

func TestRestoreRefusesAForgedVault(t *testing.T) {
	t.Parallel()
	_, sheet, _ := create(t)
	recovery, err := crypt.ParseIdentity(sheet.Key)
	if err != nil {
		t.Fatal(err)
	}

	// The strongest forgery: a well-formed vault, encrypted to the user's real
	// recovery key, that lists the attacker as a device.
	evil, err := crypt.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	remote := newRemote(t)
	a := attack(t, remote)
	c := credentials{model.NewID(), newToken(), evil}
	keys := []trust.Key{
		{Role: trust.Device, Name: "laptop", Recipient: evil.Recipient().String()},
		{Role: trust.Recovery, Name: "recovery key", Recipient: recovery.Recipient().String()},
	}
	forged, err := (&Snapshot{}).write(t.Context(), a.repo, c, next{keys: keys, now: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.repo.Push(t.Context(), forged.commit); err != nil {
		t.Fatal(err)
	}
	if _, err := Restore(t.Context(), newHome(t), setup(remote, "x"), sheet.Key, sheet.CheckCode, keepAll); !errors.Is(err, ErrForged) {
		t.Errorf("got %v, want ErrForged", err)
	}
}

func TestConflictingSavesNeverOverwrite(t *testing.T) {
	t.Parallel()
	first, sheet, remote := create(t)
	save(t, first, "demo-shop", "A", "FAKE_a")
	second, err := Restore(t.Context(), newHome(t), setup(remote, "desktop"), sheet.Key, sheet.CheckCode, keepAll)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := first.Pull(t.Context(), trustAll); err != nil {
		t.Fatal(err)
	}

	// The first device saves after the second has pulled but before it pushes.
	if _, err := second.Pull(t.Context(), trustNone); err != nil {
		t.Fatal(err)
	}
	save(t, first, "demo-shop", "A", "FAKE_first")
	p := second.Current().Find("demo-shop")
	p.Set(model.Production, "A", model.Variable{Value: secret.New("FAKE_second")}, time.Now())
	if err := second.Save(t.Context(), p); !errors.Is(err, gitx.ErrRejected) {
		t.Fatalf("got %v, want ErrRejected", err)
	}

	// Nothing was saved, and simply trying again works.
	if got := value(t, second, "demo-shop", "A"); got != "FAKE_a" {
		t.Error("a rejected save changed the local copy")
	}
	if _, err := second.Pull(t.Context(), trustNone); err != nil {
		t.Fatal(err)
	}
	if got := value(t, second, "demo-shop", "A"); got != "FAKE_first" {
		t.Error("the first device's value was lost")
	}
	save(t, second, "demo-shop", "A", "FAKE_second")
}

func TestOfflineReadsWorkAndWritesFail(t *testing.T) {
	t.Parallel()
	v, _, remote := create(t)
	save(t, v, "demo-shop", "A", "FAKE_a")
	if err := os.Rename(remote, remote+".gone"); err != nil {
		t.Fatal(err)
	}
	if got := value(t, v, "demo-shop", "A"); got != "FAKE_a" {
		t.Error("offline read failed")
	}
	if _, err := v.Pull(t.Context(), trustNone); err == nil {
		t.Error("a pull without a remote succeeded")
	}
}

func TestDeletedCloneIsDownloadedAgain(t *testing.T) {
	t.Parallel()
	v, _, _ := create(t)
	save(t, v, "demo-shop", "A", "FAKE_a")
	if err := os.RemoveAll(v.home.Repo()); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Load(t.Context()); err == nil {
		t.Error("Load worked without a clone")
	}
	if _, err := v.Pull(t.Context(), trustNone); err != nil {
		t.Fatal(err)
	}
	if got := value(t, v, "demo-shop", "A"); got != "FAKE_a" {
		t.Error("the value is different after downloading again")
	}
}

func TestTamperedPinsAreNoticed(t *testing.T) {
	t.Parallel()
	v, _, _ := create(t)
	save(t, v, "demo-shop", "A", "FAKE_a")
	extra, err := crypt.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	v.state.Trusted = append(v.state.Trusted, trust.Key{Role: trust.Device, Name: "x", Recipient: extra.Recipient().String()})
	if _, err := v.Load(t.Context()); !errors.Is(err, ErrDamagedClone) {
		t.Errorf("got %v, want ErrDamagedClone", err)
	}
}

func TestDuplicateProjectNamesAreRefused(t *testing.T) {
	t.Parallel()
	v, _, _ := create(t)
	save(t, v, "demo-shop", "A", "x")
	if _, err := v.Pull(t.Context(), trustNone); err != nil {
		t.Fatal(err)
	}
	p, err := model.NewProject("DEMO-shop")
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Save(t.Context(), p); err == nil {
		t.Error("a second project with the same name was saved")
	}
}

func TestRequiredSignatures(t *testing.T) {
	t.Parallel()
	newKey := func(name string) string {
		path := filepath.Join(t.TempDir(), name)
		if out, err := exec.CommandContext(context.Background(), "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", path).CombinedOutput(); err != nil {
			t.Skipf("ssh-keygen is not available: %v %s", err, out)
		}
		return path
	}
	first, sheet, remote := create(t)
	if err := first.SignWith(newKey("first") + ".pub"); err != nil {
		t.Fatal(err)
	}
	save(t, first, "demo-shop", "A", "FAKE_a") // Signed by first.

	s := setup(remote, "desktop")
	s.SigningKey = newKey("second")
	second, err := Restore(t.Context(), newHome(t), s, sheet.Key, sheet.CheckCode, keepAll)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := first.Pull(t.Context(), trustAll); !errors.Is(err, gitx.ErrSignature) {
		t.Fatalf("got %v, want ErrSignature", err)
	}
	if _, err := first.TrustSigner(s.SigningKey + ".pub"); err != nil {
		t.Fatal(err)
	}
	if _, err := first.Pull(t.Context(), trustAll); err != nil {
		t.Errorf("after trusting the signer: %v", err)
	}
	if _, err := second.Pull(t.Context(), trustNone); err != nil {
		t.Errorf("second device: %v", err)
	}
}
