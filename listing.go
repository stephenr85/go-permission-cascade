package cascade

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
)

// ListingColumns name where a registered type's table keeps what a listing filters on. Every name
// must be a plain SQL identifier (letters, digits and underscores, not starting with a digit); a
// renderer writes them into SQL as they are, so [Gate.Register] refuses any other.
type ListingColumns struct {
	// Table is the type's table. Required.
	Table string
	// Key is the column holding a record's key; "id" when empty.
	Key string
	// Team is the column holding a record's team, the one [Teamed] returns; empty when records
	// have none. A NULL team is a record with no team of its own.
	Team string
	// Owner says who owns a row; its zero value lists no owner rows.
	Owner OwnerColumns
	// Tier is the column holding a record's own reach tier, the one [Visible] returns; empty when
	// the type has no tiers.
	Tier string
	// Listed is an optional boolean column: a row whose value is false is left out of a listing's
	// tier rows, while NULL and true count as listed. It needs Tier.
	Listed string
}

// OwnerColumns say who owns a row: a single owner column, a type-and-id pair, or a list of owners
// in a join table. They must name the owners [Owned] returns.
type OwnerColumns struct {
	// ID is the column holding an owner's id: on the type's table, or on Through when set.
	ID string
	// Type is the column holding an owner's principal type, for a type-and-id pair. With no Type
	// column, Is names the one principal type the ids belong to.
	Type string
	// Is is the principal type every id in the ID column names, for a single owner column.
	Is string
	// Through names a join table that lists a record's owners, one row each.
	Through *OwnerTable
}

// OwnerTable is a join table listing owners. Its owner columns are [OwnerColumns] ID and Type.
type OwnerTable struct {
	// Name is the join table. Required.
	Name string
	// Record is its column holding the owned record's key. Required.
	Record string
	// RecordType, when set, is its column holding the owned record's type, as [Typed.CascadeType]
	// returns it, for a join table shared by several types.
	RecordType string
}

// TeamScope restricts a listing's rows by the type's team column.
type TeamScope uint8

const (
	// AnyTeam matches rows of every team. A type with no team column is always AnyTeam.
	AnyTeam TeamScope = iota
	// InTeam matches rows whose team is the listing's team, and rows with no team.
	InTeam
	// NoTeam matches rows with no team (a NULL team column).
	NoTeam
)

// Listing describes the rows of a registered type a principal may list: those whose per-record
// [View] would allow them through a class permission, the owner, a direct grant or the record's own
// reach tier. It is a plain value; a renderer such as package sqlstore's turns it into a query
// condition. A row is in the listing when it is in any of these branches:
//
//   - All: every row, within AllScope;
//   - Owner: every row Owner owns (see [ListingColumns].Owner), within OwnerScope;
//   - shared: every row whose own tier is in Tiers and that is listed (see [ListingColumns].Listed),
//     or whose key is in Allow, within SharedScope, and whose key is not in Deny.
//
// Deny subtracts from the shared branch only: a direct deny never hides a row from its owner or
// from a principal with the class permission, because neither can be refused on a record.
type Listing struct {
	// Type is the record type listed.
	Type string
	// Columns are the type's listing columns.
	Columns ListingColumns
	// Team is the listing's team, the team on its context; HasTeam is false when there is none. It
	// is the team InTeam matches.
	Team    string
	HasTeam bool

	// All lists every row within AllScope.
	All      bool
	AllScope TeamScope
	// Owner, when set, lists the rows it owns within OwnerScope.
	Owner      *Ref
	OwnerScope TeamScope
	// Tiers and Allow make the shared branch, within SharedScope; Deny is subtracted from it.
	Tiers       []string
	Allow       []string
	Deny        []string
	SharedScope TeamScope
}

// Nothing reports whether l matches no row.
func (l Listing) Nothing() bool {
	return !l.All && l.Owner == nil && len(l.Tiers) == 0 && len(l.Allow) == 0
}

// Everything reports whether l matches every row.
func (l Listing) Everything() bool {
	return l.All && (l.AllScope == AnyTeam || l.Columns.Team == "")
}

// TypeGrants is a [GrantSource] that can also return, in one call, a principal's grants on every
// record of a type. A listing reads it once. A gate whose grant source is not a TypeGrants
// cannot list, because it could not leave out the rows a principal is denied.
type TypeGrants interface {
	// GrantsOnType returns every grant on a record of type typ whose grantee is principal or a role
	// principal holds in the team (none when hasTeam is false: roles held in no team only). An
	// error is a failure.
	GrantsOnType(ctx context.Context, principal Ref, team string, hasTeam bool, typ string) ([]Grant, error)
}

// ErrNoListing is wrapped by the error [Gate.Listing] returns for a type that is not registered,
// or that was registered with no listing columns.
var ErrNoListing = errors.New("cascade: no listing")

// Listing returns what principal (nil for a guest) may list of type t, in the team on ctx (see
// [WithTeam]). It agrees with the per-record [View] of the cascade policy: no row it lists is one
// that View, asked in the same context, refuses, with the exception documented below. A listing
// asks for no record's owners or containers, and reads the gate's grants in one call.
//
//   - A principal holding {type}.view lists every row in the team.
//   - An owner lists their own rows when they hold {type}.own.view, in the team, and in every team
//     when they are inherent stewards ([TypeOptions].Stewardship; for a listing,
//     [StewardshipAuto] counts as on when the type has a Tier column).
//   - Rows whose own tier is one the type's [ReachResolver] lists for principal
//     ([ReachResolver.ListableTiers], asked with ctx) and that are listed, and rows with a direct
//     allow grant to principal or its roles (view or manage), are listed when they are in the
//     team, minus rows with a direct view deny.
//   - A guest lists only listed rows of the tiers listable to a guest, in every team.
//
// "In the team" is the listing's team or no team when ctx has a team, and no team when it has
// none (permission branches then take every team, since a permission held in no team counts in
// every team). A row of another team is judged in that team by the per-record check, where roles
// and grants the listing cannot see may refuse it; the listing leaves it out.
//
// A listing reads a record's own tier and its direct grants only. A tier or grant inherited from a
// container is honoured by the per-record check, not by the listing: a record shared only through
// its container opens but is not listed, and a record whose container carries a deny for the
// principal is listed by its own tier although its page refuses it. Before hooks, instance
// permissions and stewards borrowed from a container are not read either. A type whose literal
// override answers View lists everything or nothing; a type with its own Policy is listed as the
// cascade would list it.
func (g *Gate) Listing(ctx context.Context, principal *Ref, t Typed) (Listing, error) {
	name := t.CascadeType()
	g.mu.RLock()
	opts, registered := g.types[name]
	g.mu.RUnlock()
	if !registered || opts.Listing == nil {
		return Listing{}, fmt.Errorf("%w: type %q has no listing columns", ErrNoListing, name)
	}
	cols := *opts.Listing
	l := Listing{Type: name, Columns: cols}
	l.Team, l.HasTeam = TeamFromContext(ctx)

	if v, ok := opts.Overrides[View]; ok {
		l.All = v
		return l, nil
	}

	// scope is the team scope of rows a permission held in the listing's team admits, shared the
	// team scope of tier and grant rows.
	scope, shared := AnyTeam, AnyTeam
	if cols.Team != "" {
		shared = NoTeam
		if l.HasTeam {
			scope, shared = InTeam, InTeam
		}
	}
	l.AllScope, l.OwnerScope, l.SharedScope = scope, scope, shared

	reach := g.reach
	if opts.Reach != nil {
		reach = opts.Reach
	}
	tiers := func() error {
		if cols.Tier == "" || reach == nil {
			return nil
		}
		listable, err := reach.ListableTiers(ctx, principal)
		l.Tiers = sortedSet(listable)
		return err
	}

	if principal == nil {
		// A guest holds no role or grant that another team could deny, so its tier rows are
		// not limited to the team.
		l.SharedScope = AnyTeam
		return l, tiers()
	}

	req := Request{Principal: principal, Team: l.Team, HasTeam: l.HasTeam, permits: g.permits, held: &heldNames{}}
	typ := Type(name)
	all, err := req.Holds(ctx, Name(typ, ActionView))
	if err != nil {
		return Listing{}, err
	}
	l.All = all
	if l.Everything() {
		return l, nil
	}

	if ownsRows(cols.Owner, *principal) {
		steward := opts.Stewardship == StewardshipOn || (opts.Stewardship == StewardshipAuto && cols.Tier != "")
		if steward {
			l.Owner, l.OwnerScope = principal, AnyTeam
		} else if ok, err := req.Holds(ctx, Name(typ, QualifierOwn, ActionView)); err != nil {
			return Listing{}, err
		} else if ok {
			l.Owner = principal
		}
	}

	if err := tiers(); err != nil {
		return Listing{}, err
	}

	if g.grants != nil {
		src, ok := g.grants.(TypeGrants)
		if !ok {
			return Listing{}, fmt.Errorf("%w: the gate's grant source cannot list grants by type (see TypeGrants)", ErrNoListing)
		}
		grants, err := src.GrantsOnType(ctx, *principal, l.Team, l.HasTeam, name)
		if err != nil {
			return Listing{}, err
		}
		var allow, deny []string
		for _, gr := range grants {
			if gr.On.Type != name {
				continue
			}
			switch {
			case gr.Effect == EffectAllow:
				allow = append(allow, gr.On.ID)
			case gr.Effect == EffectDeny && gr.Ability == GrantView:
				deny = append(deny, gr.On.ID)
			}
		}
		l.Allow, l.Deny = sortedSet(allow), sortedSet(deny)
	}
	return l, nil
}

// ownsRows reports whether rows can be owned by principal under cols: a single owner column names
// one principal type.
func ownsRows(cols OwnerColumns, principal Ref) bool {
	if cols.ID == "" {
		return false
	}
	return cols.Type != "" || cols.Is == principal.Type
}

func sortedSet(s []string) []string {
	if len(s) == 0 {
		return nil
	}
	out := slices.Clone(s)
	slices.Sort(out)
	return slices.Compact(out)
}

var identifier = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// IsIdentifier reports whether s is a plain SQL identifier: letters, digits and underscores, not
// starting with a digit. Listing columns must be.
func IsIdentifier(s string) bool { return identifier.MatchString(s) }

// check validates the columns and fills in defaults.
func (c *ListingColumns) check() error {
	if c.Key == "" {
		c.Key = "id"
	}
	type named struct{ what, name string }
	required := []named{{"table", c.Table}, {"key", c.Key}}
	optional := []named{
		{"team", c.Team}, {"tier", c.Tier}, {"listed", c.Listed},
		{"owner id", c.Owner.ID}, {"owner type", c.Owner.Type},
	}
	if c.Owner.Through != nil {
		required = append(required, named{"owner table", c.Owner.Through.Name}, named{"owner table record", c.Owner.Through.Record})
		optional = append(optional, named{"owner table record type", c.Owner.Through.RecordType})
	}
	for _, n := range required {
		if !IsIdentifier(n.name) {
			return fmt.Errorf("listing %s column %q is not a plain identifier", n.what, n.name)
		}
	}
	for _, n := range optional {
		if n.name != "" && !IsIdentifier(n.name) {
			return fmt.Errorf("listing %s column %q is not a plain identifier", n.what, n.name)
		}
	}
	if c.Listed != "" && c.Tier == "" {
		return errors.New("a listing's listed column needs a tier column")
	}
	o := c.Owner
	switch {
	case o.ID == "" && (o.Type != "" || o.Is != "" || o.Through != nil):
		return errors.New("a listing's owner needs an id column")
	case o.ID != "" && o.Type == "" && o.Is == "":
		return errors.New("a listing's owner id column needs an owner type column or the principal type it names (Is)")
	case o.Type != "" && o.Is != "":
		return errors.New("a listing's owner has both a type column and a principal type (Is); name one")
	}
	return nil
}
