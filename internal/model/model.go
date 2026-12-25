// Package model defines what a vault stores for each project.
package model

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/kennethkimachia/keyharbor/internal/dotenv"
	"github.com/kennethkimachia/keyharbor/internal/secret"
)

// Environment is where a set of variables is used.
type Environment string

// The environments every project has.
const (
	Development Environment = "development"
	Preview     Environment = "preview"
	Production  Environment = "production"
)

// Environments lists the environments in display order.
func Environments() []Environment { return []Environment{Development, Preview, Production} }

// ParseEnvironment checks an environment name.
func ParseEnvironment(name string) (Environment, error) {
	if e := Environment(name); slices.Contains(Environments(), e) {
		return e, nil
	}
	return "", errors.New("the environment must be development, preview or production")
}

// Variable is one stored value with its context.
type Variable struct {
	Value        secret.Value
	Service      string
	DashboardURL string
	CreatedAt    time.Time
	// RotatedAt is zero until the value is replaced for the first time.
	RotatedAt time.Time
}

// Deployment is one place a project runs.
type Deployment struct {
	Platform string `json:"platform"`
	URL      string `json:"url,omitempty"`
	Status   string `json:"status,omitempty"`
}

// Project is everything stored for one project.
type Project struct {
	ID           string
	Name         string
	Notes        string
	Deployments  []Deployment
	Services     []string
	Environments map[Environment]map[string]Variable
	UpdatedAt    time.Time
}

// NewProject creates an empty project with a random ID.
func NewProject(name string) (*Project, error) {
	name = strings.TrimSpace(name)
	if err := CheckLabel(name); err != nil {
		return nil, err
	}
	return &Project{ID: NewID(), Name: name, Environments: map[Environment]map[string]Variable{}}, nil
}

// NewID returns 128 random bits as hex. Project files are named after it, so
// it must reveal nothing.
func NewID() string {
	var b [16]byte
	_, _ = rand.Read(b[:]) // Never fails; see the crypto/rand docs.
	return hex.EncodeToString(b[:])
}

// ValidID reports whether id has the form NewID produces.
func ValidID(id string) bool {
	return len(id) == 32 && strings.Trim(id, "0123456789abcdef") == ""
}

// ErrLabel means a short text field cannot be used.
var ErrLabel = errors.New("names must be 1 to 100 printable characters")

// CheckLabel checks a short text field such as a project or service name.
func CheckLabel(s string) error {
	if s == "" || s != strings.TrimSpace(s) || utf8.RuneCountInString(s) > 100 || !printable(s) {
		return ErrLabel
	}
	return nil
}

// ErrURL means a link cannot be used.
var ErrURL = errors.New("links must start with https:// or http:// and must not contain a password")

// CheckURL checks a link. Passwords inside links are refused because links are
// shown on screen.
func CheckURL(s string) error {
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || !printable(s) {
		return ErrURL
	}
	return nil
}

func printable(s string) bool {
	return utf8.ValidString(s) && !strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) })
}

// Set adds or replaces a variable and reports what changed. Empty service and
// link fields keep whatever was stored before.
func (p *Project) Set(env Environment, name string, v Variable, now time.Time) ChangeKind {
	vars := p.Environments[env]
	if vars == nil {
		vars = map[string]Variable{}
		p.Environments[env] = vars
	}
	old, existed := vars[name]

	next := Variable{Value: v.Value, Service: v.Service, DashboardURL: v.DashboardURL, CreatedAt: now}
	if existed {
		next.CreatedAt, next.RotatedAt = old.CreatedAt, old.RotatedAt
		if next.Service == "" {
			next.Service = old.Service
		}
		if next.DashboardURL == "" {
			next.DashboardURL = old.DashboardURL
		}
		if !next.Value.Equal(old.Value) {
			next.RotatedAt = now
		}
	}
	if next.Service != "" {
		p.AddService(next.Service)
	}
	vars[name] = next

	switch {
	case !existed:
		return Added
	case next.equal(old):
		return Unchanged
	}
	return Updated
}

// Unset removes a variable and reports whether it was there.
func (p *Project) Unset(env Environment, name string) bool {
	_, ok := p.Environments[env][name]
	delete(p.Environments[env], name)
	return ok
}

// AddService records that the project uses a service.
func (p *Project) AddService(name string) {
	if !p.HasService(name) {
		p.Services = append(p.Services, name)
		slices.Sort(p.Services)
	}
}

// HasService reports whether the project uses a service, ignoring case.
func (p *Project) HasService(name string) bool {
	return slices.ContainsFunc(p.Services, func(s string) bool { return strings.EqualFold(s, name) })
}

// HasPlatform reports whether the project is deployed on a platform, ignoring
// case.
func (p *Project) HasPlatform(name string) bool {
	return slices.ContainsFunc(p.Deployments, func(d Deployment) bool { return strings.EqualFold(d.Platform, name) })
}

// SetDeployment adds a deployment, or updates the status of the one with the
// same platform and link.
func (p *Project) SetDeployment(d Deployment) {
	for i, have := range p.Deployments {
		if strings.EqualFold(have.Platform, d.Platform) && have.URL == d.URL {
			p.Deployments[i].Status = d.Status
			return
		}
	}
	p.Deployments = append(p.Deployments, d)
}

// Names returns the variable names of an environment in order.
func (p *Project) Names(env Environment) []string {
	names := make([]string, 0, len(p.Environments[env]))
	for name := range p.Environments[env] {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

func (v Variable) equal(o Variable) bool {
	return v.Value.Equal(o.Value) && v.Service == o.Service && v.DashboardURL == o.DashboardURL &&
		v.CreatedAt.Equal(o.CreatedAt) && v.RotatedAt.Equal(o.RotatedAt)
}

// Validate checks every field. It runs on whatever comes out of the vault,
// because a vault file may have been written by a buggy or hostile client.
func (p *Project) Validate() error {
	invalid := errors.New("the project contains invalid data")
	if !ValidID(p.ID) || CheckLabel(p.Name) != nil || !utf8.ValidString(p.Notes) {
		return invalid
	}
	for _, s := range p.Services {
		if CheckLabel(s) != nil {
			return invalid
		}
	}
	for _, d := range p.Deployments {
		if CheckLabel(d.Platform) != nil || (d.URL != "" && CheckURL(d.URL) != nil) || (d.Status != "" && CheckLabel(d.Status) != nil) {
			return invalid
		}
	}
	for env, vars := range p.Environments {
		if _, err := ParseEnvironment(string(env)); err != nil {
			return invalid
		}
		for name, v := range vars {
			if !dotenv.ValidKey(name) || strings.ContainsRune(v.Value.Reveal(), 0) ||
				(v.Service != "" && CheckLabel(v.Service) != nil) || (v.DashboardURL != "" && CheckURL(v.DashboardURL) != nil) {
				return invalid
			}
		}
	}
	return nil
}
