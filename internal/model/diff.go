package model

import "slices"

// ChangeKind says what happened to a variable.
type ChangeKind string

// What can happen to a variable.
const (
	Added     ChangeKind = "added"
	Updated   ChangeKind = "updated"
	Removed   ChangeKind = "removed"
	Unchanged ChangeKind = "unchanged"
)

// VariableChange names a variable that changed. It cannot hold a value.
type VariableChange struct {
	Environment Environment
	Name        string
	Kind        ChangeKind
}

// ProjectChange describes what differs between two versions of a project.
type ProjectChange struct {
	Name string
	// Kind describes the project as a whole.
	Kind      ChangeKind
	Variables []VariableChange
	// Details is true if notes, services, deployments or the name changed.
	Details bool
}

// Diff compares two versions of a project. Either may be nil, not both.
func Diff(before, after *Project) ProjectChange {
	c := ProjectChange{Kind: Updated}
	empty := &Project{}
	switch {
	case before == nil:
		before, c.Kind, c.Name = empty, Added, after.Name
	case after == nil:
		after, c.Kind, c.Name = empty, Removed, before.Name
	default:
		c.Name = after.Name
		c.Details = before.Name != after.Name || before.Notes != after.Notes ||
			!slices.Equal(before.Services, after.Services) || !slices.Equal(before.Deployments, after.Deployments)
	}

	for _, env := range Environments() {
		names := append(before.Names(env), after.Names(env)...)
		slices.Sort(names)
		for _, name := range slices.Compact(names) {
			was, had := before.Environments[env][name]
			is, has := after.Environments[env][name]
			switch {
			case !had:
				c.Variables = append(c.Variables, VariableChange{env, name, Added})
			case !has:
				c.Variables = append(c.Variables, VariableChange{env, name, Removed})
			case !was.equal(is):
				c.Variables = append(c.Variables, VariableChange{env, name, Updated})
			}
		}
	}
	if c.Kind == Updated && !c.Details && len(c.Variables) == 0 {
		c.Kind = Unchanged
	}
	return c
}
