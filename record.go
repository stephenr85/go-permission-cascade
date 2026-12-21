package cascade

import "context"

// Ref names a principal: a type (such as "user") and an id as text, so integer, UUID and ULID keys
// share one shape. A nil *Ref is a guest.
type Ref struct {
	Type string
	ID   string
}

// Typed is anything that names a record type: its permission segment, such as "document".
type Typed interface {
	CascadeType() string
}

// Type is a record type on its own, for checks and names that concern a type rather than one
// record: Name(Type("document"), "create") is "document.create", and a [Create] or [ViewAny] check
// takes a Type as its subject.
type Type string

// CascadeType returns the type itself.
func (t Type) CascadeType() string { return string(t) }

// Record is a stored record the cascade can judge.
type Record interface {
	Typed
	// CascadeKey returns the record's primary key as text.
	CascadeKey() string
	// Persisted reports whether the record is saved. A record that merely holds an assigned key is
	// not persisted, and is judged by class permissions alone.
	Persisted() bool
}

// Teamed is a record that belongs to a team. A check on it runs in that team, whatever team the
// context carries.
type Teamed interface {
	// CascadeTeam returns the record's team, and false when it has none.
	CascadeTeam() (string, bool)
}

type teamKey struct{}

// WithTeam returns a context whose checks run in team id, unless the record checked names its own
// team.
func WithTeam(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, teamKey{}, id)
}

// TeamFromContext returns the team put on ctx by [WithTeam], and false when there is none.
func TeamFromContext(ctx context.Context) (string, bool) {
	id, ok := ctx.Value(teamKey{}).(string)
	return id, ok
}

// TeamFor returns the team a check on subject runs in: the subject's own team when it is [Teamed]
// and names one, else the team on ctx, else none (false).
func TeamFor(ctx context.Context, subject any) (string, bool) {
	if t, ok := subject.(Teamed); ok {
		if id, ok := t.CascadeTeam(); ok {
			return id, true
		}
	}
	return TeamFromContext(ctx)
}

// Permits answers the one question every rung of the cascade asks: does this principal hold this
// permission name in this team? team is "" with hasTeam false when the check runs in no team. A
// store implements it; an error is a failure, never a refusal.
type Permits interface {
	Permits(ctx context.Context, principal Ref, team string, hasTeam bool, name string) (bool, error)
}

// PermissionLister is a [Permits] that can also list every permission name a principal holds in a
// team. When the gate's Permits implements it, a check loads those names once and answers every
// rung from them.
type PermissionLister interface {
	PermissionNames(ctx context.Context, principal Ref, team string, hasTeam bool) ([]string, error)
}

// Owned is a record with owners: one for a single owner column or a type-and-id owner pair, several
// for a membership list. It is asked only for a persisted record, and may read storage; an error is a
// failure, never a refusal.
type Owned interface {
	CascadeOwners(ctx context.Context) ([]Ref, error)
}

// PermitsFunc adapts a function to [Permits].
type PermitsFunc func(ctx context.Context, principal Ref, team string, hasTeam bool, name string) (bool, error)

// Permits calls f.
func (f PermitsFunc) Permits(ctx context.Context, principal Ref, team string, hasTeam bool, name string) (bool, error) {
	return f(ctx, principal, team, hasTeam, name)
}
