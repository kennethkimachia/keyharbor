package model

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/kennethkimachia/keyharbor/internal/secret"
)

// SchemaVersion is the version of the project format this build writes. Raise
// it when the format changes, and add a migration to Decode.
const SchemaVersion = 1

// ErrTooNew means the data was written by a newer version of KeyHarbor.
var ErrTooNew = errors.New("the vault was written by a newer version of KeyHarbor; please upgrade")

// The wire types exist so that Project can keep its values in secret.Value,
// which refuses to be encoded. This file is the only place that turns project
// secrets into bytes, and those bytes go straight to encryption.
type wireProject struct {
	Schema       int                                     `json:"schema"`
	ID           string                                  `json:"id"`
	Name         string                                  `json:"name"`
	Notes        string                                  `json:"notes,omitempty"`
	Deployments  []Deployment                            `json:"deployments,omitempty"`
	Services     []string                                `json:"services,omitempty"`
	Environments map[Environment]map[string]wireVariable `json:"environments"`
	UpdatedAt    time.Time                               `json:"updated_at"`
}

type wireVariable struct {
	Value        string    `json:"value"`
	Service      string    `json:"service,omitempty"`
	DashboardURL string    `json:"dashboard_url,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
	RotatedAt    time.Time `json:"rotated_at,omitzero"`
}

// Encode returns the project as JSON, including its secrets in plain text. The
// caller must encrypt the result and must not store it.
func Encode(p *Project) ([]byte, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	w := wireProject{
		Schema: SchemaVersion, ID: p.ID, Name: p.Name, Notes: p.Notes,
		Deployments: p.Deployments, Services: p.Services, UpdatedAt: p.UpdatedAt,
		Environments: map[Environment]map[string]wireVariable{},
	}
	for env, vars := range p.Environments {
		w.Environments[env] = make(map[string]wireVariable, len(vars))
		for name, v := range vars {
			w.Environments[env][name] = wireVariable{v.Value.Reveal(), v.Service, v.DashboardURL, v.CreatedAt, v.RotatedAt}
		}
	}
	data, err := json.Marshal(w)
	if err != nil {
		return nil, errors.New("could not encode the project")
	}
	return data, nil
}

// Decode reads the output of Encode.
func Decode(data []byte) (*Project, error) {
	var w wireProject
	if err := DecodeStrict(data, SchemaVersion, &w); err != nil {
		return nil, err
	}
	p := &Project{
		ID: w.ID, Name: w.Name, Notes: w.Notes, Deployments: w.Deployments,
		Services: w.Services, UpdatedAt: w.UpdatedAt,
		Environments: map[Environment]map[string]Variable{},
	}
	for env, vars := range w.Environments {
		p.Environments[env] = make(map[string]Variable, len(vars))
		for name, v := range vars {
			p.Environments[env][name] = Variable{secret.New(v.Value), v.Service, v.DashboardURL, v.CreatedAt, v.RotatedAt}
		}
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return p, nil
}

// DecodeStrict reads JSON that has a top-level "schema" number. It refuses
// unknown fields and trailing data. Its errors never quote the input, unlike
// those of encoding/json.
func DecodeStrict(data []byte, current int, into any) error {
	var version struct {
		Schema int `json:"schema"`
	}
	if err := json.Unmarshal(data, &version); err != nil || version.Schema < 1 {
		return errors.New("the data is not in KeyHarbor's format")
	}
	if version.Schema > current {
		return ErrTooNew
	}
	// Migrations from older versions belong here, once there is one.
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil || dec.More() {
		return fmt.Errorf("the data does not match format version %d", version.Schema)
	}
	return nil
}
