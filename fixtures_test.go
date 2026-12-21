package cascade_test

import (
	"context"

	cascade "github.com/stephenr85/go-permission-cascade"
)

// record is a generic test record: a type, a key, an owner and an optional team.
type record struct {
	typ, key, owner string
	team            string
	hasTeam         bool
	saved           bool
}

func (r record) CascadeType() string { return r.typ }
func (r record) CascadeKey() string  { return r.key }
func (r record) Persisted() bool     { return r.saved }

// teamed is a record that names its own team.
type teamed struct{ record }

func (t teamed) CascadeTeam() (string, bool) { return t.team, t.hasTeam }

func saved(typ, key, owner string) record {
	return record{typ: typ, key: key, owner: owner, saved: true}
}

func user(id string) *cascade.Ref { return &cascade.Ref{Type: "user", ID: id} }

// grants is a map-backed Permits: team ("" for none) -> principal id -> permission names.
type grants map[string]map[string][]string

func (g grants) Permits(_ context.Context, p cascade.Ref, team string, _ bool, name string) (bool, error) {
	for _, n := range g[team][p.ID] {
		if n == name {
			return true, nil
		}
	}
	return false, nil
}

// ownerPolicy is a hand-written policy for the gate's own tests, independent of the cascade: the
// class permission {type}.{action}, else the record's owner.
var ownerPolicy = cascade.PolicyFunc(func(ctx context.Context, req cascade.Request) (cascade.Decision, error) {
	t := cascade.Type(req.Subject.(cascade.Typed).CascadeType())
	ok, err := req.Holds(ctx, cascade.Name(t, req.Ability.Action()))
	if err != nil || ok {
		return cascade.Decide(ok), err
	}
	r, isRecord := req.Subject.(record)
	return cascade.Decide(isRecord && req.Principal != nil && r.owner == req.Principal.ID), nil
})
