package vault

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/kennethkimachia/keyharbor/internal/crypt"
	"github.com/kennethkimachia/keyharbor/internal/gitx"
	"github.com/kennethkimachia/keyharbor/internal/model"
	"github.com/kennethkimachia/keyharbor/internal/trust"
)

// Snapshot is the decrypted, verified content of one vault commit.
type Snapshot struct {
	commit   string
	tree     gitx.Tree
	manifest manifest
	projects map[string]*model.Project
}

// Projects returns every project, sorted by name.
func (s *Snapshot) Projects() []*model.Project {
	list := make([]*model.Project, 0, len(s.projects))
	for _, p := range s.projects {
		list = append(list, p)
	}
	slices.SortFunc(list, func(a, b *model.Project) int {
		return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
	})
	return list
}

// Find returns the project with a name, ignoring case, or nil.
func (s *Snapshot) Find(name string) *model.Project {
	for _, p := range s.projects {
		if strings.EqualFold(p.Name, strings.TrimSpace(name)) {
			return p
		}
	}
	return nil
}

// readManifest reads the files of a commit and returns the encrypted manifest.
func readManifest(ctx context.Context, repo *gitx.Repo, commit string) (gitx.Tree, []byte, error) {
	tree, err := repo.Tree(ctx, commit)
	if err != nil {
		return nil, nil, err
	}
	if _, err := projectIDs(tree); err != nil {
		return nil, nil, err
	}
	files, err := repo.Read(ctx, tree, []string{headerPath, manifestPath})
	if err != nil {
		return nil, nil, err
	}
	if err := checkHeader(files[headerPath]); err != nil {
		return nil, nil, err
	}
	return tree, files[manifestPath], nil
}

// loadSnapshot decrypts a commit and checks all of it: that every file was
// written by a key holder, that no file is missing, added or out of date
// compared with the manifest, and that the content is well formed.
func loadSnapshot(ctx context.Context, repo *gitx.Repo, commit string, c credentials) (*Snapshot, error) {
	tree, sealed, err := readManifest(ctx, repo, commit)
	if err != nil {
		return nil, err
	}
	body, err := c.open(kindManifest, sealed)
	if err != nil {
		return nil, err
	}
	s := &Snapshot{commit: commit, tree: tree, projects: map[string]*model.Project{}}
	if err := model.DecodeStrict(body, formatSchema, &s.manifest); err != nil {
		return nil, err
	}
	if err := trust.Validate(s.manifest.Keys); err != nil {
		return nil, err
	}

	ids, err := projectIDs(tree)
	if err != nil {
		return nil, err
	}
	if len(ids) != len(s.manifest.Projects) {
		return nil, ErrTampered
	}
	paths := make([]string, len(ids))
	for i, id := range ids {
		paths[i] = projectPath(id)
	}
	files, err := repo.Read(ctx, tree, paths)
	if err != nil {
		return nil, err
	}
	names := map[string]bool{}
	for _, id := range ids {
		data := files[projectPath(id)]
		if s.manifest.Projects[id] != hash(data) {
			return nil, ErrTampered
		}
		p, err := c.openProject(id, data)
		if err != nil {
			return nil, err
		}
		if name := strings.ToLower(p.Name); names[name] {
			return nil, errors.New("the vault has two projects with the same name")
		} else {
			names[name] = true
		}
		s.projects[id] = p
	}
	return s, nil
}

func (c credentials) openProject(id string, data []byte) (*model.Project, error) {
	body, err := c.open(kindProject, data)
	if errors.Is(err, crypt.ErrWrongKey) {
		return nil, ErrTampered // The manifest opened, so this should have too.
	}
	if err != nil {
		return nil, err
	}
	p, err := model.Decode(body)
	if err != nil {
		return nil, err
	}
	if p.ID != id {
		return nil, ErrTampered
	}
	return p, nil
}

// next describes the commit that should follow a snapshot.
type next struct {
	keys     []trust.Key
	changed  []*model.Project
	now      time.Time
	signWith string
}

// write encrypts and stores a new commit after s. It does not push it. For the
// first commit of a vault, s is an empty Snapshot.
func (s *Snapshot) write(ctx context.Context, repo *gitx.Repo, c credentials, n next) (*Snapshot, error) {
	to, err := trust.Recipients(n.keys)
	if err != nil {
		return nil, err
	}
	after := &Snapshot{
		projects: map[string]*model.Project{},
		manifest: manifest{
			Schema: formatSchema, Revision: s.manifest.Revision + 1, UpdatedAt: n.now,
			Keys: n.keys, Projects: map[string]string{},
		},
	}
	for id, p := range s.projects {
		after.projects[id], after.manifest.Projects[id] = p, s.manifest.Projects[id]
	}

	files := map[string][]byte{headerPath: encodeHeader()}
	for _, p := range n.changed {
		if same := after.Find(p.Name); same != nil && same.ID != p.ID {
			return nil, fmt.Errorf("there is already a project named %q", same.Name)
		}
		body, err := model.Encode(p)
		if err != nil {
			return nil, err
		}
		sealed, err := c.seal(kindProject, body, to)
		if err != nil {
			return nil, err
		}
		files[projectPath(p.ID)] = sealed
		after.projects[p.ID], after.manifest.Projects[p.ID] = p, hash(sealed)
	}

	body, err := json.Marshal(after.manifest)
	if err != nil {
		return nil, errors.New("could not encode the vault data")
	}
	if files[manifestPath], err = c.seal(kindManifest, body, to); err != nil {
		return nil, err
	}
	if after.commit, err = repo.Commit(ctx, s.tree, files, s.commit, n.signWith); err != nil {
		return nil, err
	}
	after.tree, err = repo.Tree(ctx, after.commit)
	return after, err
}
