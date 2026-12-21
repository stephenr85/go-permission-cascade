package sqlstore

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	cascade "github.com/stephenr85/go-permission-cascade"
)

// GrantsOnType returns the grants on every record of type typ to principal or to a role it holds in
// the team, in one query. It implements [cascade.TypeGrants], which a listing needs.
func (s *Store) GrantsOnType(ctx context.Context, principal cascade.Ref, team string, hasTeam bool, typ string) ([]cascade.Grant, error) {
	return s.grants(ctx, "g.grantable_type = ?", []any{typ}, principal, team, hasTeam)
}

// Condition renders a listing as a condition on the listed type's table and its arguments, for a
// host's own SELECT: "SELECT ... FROM <table> WHERE " + cond, with the host's other filters, joins
// and ordering around it. Columns are qualified with the table's name, so the table must not be
// aliased. after is the number of placeholders that come before the condition in the host's query:
// for PostgreSQL the condition numbers its own from after+1 ($1 when after is 0); for SQLite it
// writes ? and after is ignored.
//
// Keys and owner ids are passed as the text the store keeps, and the database converts them to the
// column's type: the key and owner columns may be integers (BIGINT on PostgreSQL), text or UUIDs.
// On PostgreSQL an id that does not convert, such as a non-numeric id against an integer column,
// makes the host's query fail.
//
// Every column name is checked again here; a listing whose columns are not plain identifiers is
// an error, never rendered. A listing that matches nothing renders "1 = 0" and one that matches
// everything "1 = 1".
func (s *Store) Condition(l cascade.Listing, after int) (string, []any, error) {
	if err := checkColumns(l.Columns); err != nil {
		return "", nil, err
	}
	r := renderer{l: l, cols: l.Columns}
	cond := r.listing()
	if s.dialect == Postgres {
		cond = numbered(cond, after)
	}
	return cond, r.args, nil
}

func checkColumns(c cascade.ListingColumns) error {
	names := []string{c.Table, c.Key, c.Team, c.Tier, c.Listed, c.Owner.ID, c.Owner.Type}
	if t := c.Owner.Through; t != nil {
		names = append(names, t.Name, t.Record, t.RecordType)
	}
	if c.Table == "" || c.Key == "" {
		return fmt.Errorf("sqlstore: a listing needs a table and a key column")
	}
	for _, n := range names {
		if n != "" && !cascade.IsIdentifier(n) {
			return fmt.Errorf("sqlstore: listing column %q is not a plain identifier", n)
		}
	}
	return nil
}

type renderer struct {
	l    cascade.Listing
	cols cascade.ListingColumns
	args []any
}

func (r *renderer) col(name string) string { return r.cols.Table + "." + name }

func (r *renderer) arg(v any) string {
	r.args = append(r.args, v)
	return "?"
}

func (r *renderer) in(col string, values []string) string {
	marks := make([]string, len(values))
	for i, v := range values {
		marks[i] = r.arg(v)
	}
	return col + " IN (" + strings.Join(marks, ", ") + ")"
}

func (r *renderer) listing() string {
	l := r.l
	if l.Everything() {
		return "1 = 1"
	}
	var branches []string
	if l.All {
		branches = append(branches, and("1 = 1", r.scope(l.AllScope)))
	}
	if l.Owner != nil {
		branches = append(branches, and(r.owner(*l.Owner), r.scope(l.OwnerScope)))
	}
	if shared := r.shared(); shared != "" {
		branches = append(branches, shared)
	}
	switch len(branches) {
	case 0:
		return "1 = 0"
	case 1:
		return branches[0]
	}
	return "(" + strings.Join(branches, " OR ") + ")"
}

// and joins the non-empty conditions with AND, in parentheses when there are several.
func and(conds ...string) string {
	var keep []string
	for _, c := range conds {
		if c != "" && c != "1 = 1" {
			keep = append(keep, c)
		}
	}
	switch len(keep) {
	case 0:
		return "1 = 1"
	case 1:
		return keep[0]
	}
	return "(" + strings.Join(keep, " AND ") + ")"
}

func (r *renderer) scope(s cascade.TeamScope) string {
	if r.cols.Team == "" {
		return ""
	}
	team := r.col(r.cols.Team)
	switch s {
	case cascade.InTeam:
		if !r.l.HasTeam {
			return team + " IS NULL"
		}
		return "(" + team + " = " + r.arg(r.l.Team) + " OR " + team + " IS NULL)"
	case cascade.NoTeam:
		return team + " IS NULL"
	}
	return ""
}

func (r *renderer) owner(p cascade.Ref) string {
	o := r.cols.Owner
	if t := o.Through; t != nil {
		conds := []string{t.Name + "." + t.Record + " = " + r.col(r.cols.Key)}
		if t.RecordType != "" {
			conds = append(conds, t.Name+"."+t.RecordType+" = "+r.arg(r.l.Type))
		}
		if o.Type != "" {
			conds = append(conds, t.Name+"."+o.Type+" = "+r.arg(p.Type))
		}
		conds = append(conds, t.Name+"."+o.ID+" = "+r.arg(p.ID))
		return "EXISTS (SELECT 1 FROM " + t.Name + " WHERE " + strings.Join(conds, " AND ") + ")"
	}
	if o.Type != "" {
		return "(" + r.col(o.Type) + " = " + r.arg(p.Type) + " AND " + r.col(o.ID) + " = " + r.arg(p.ID) + ")"
	}
	return r.col(o.ID) + " = " + r.arg(p.ID)
}

// shared is the tier and grant rows within the shared scope, minus the denied rows; "" for none.
func (r *renderer) shared() string {
	l := r.l
	var either []string
	if len(l.Tiers) > 0 && r.cols.Tier != "" {
		tier := r.in(r.col(r.cols.Tier), l.Tiers)
		if r.cols.Listed != "" {
			listed := r.col(r.cols.Listed)
			tier = "(" + tier + " AND (" + listed + " IS NULL OR " + listed + " = TRUE))"
		}
		either = append(either, tier)
	}
	if len(l.Allow) > 0 {
		either = append(either, r.in(r.col(r.cols.Key), l.Allow))
	}
	if len(either) == 0 {
		return ""
	}
	cond := either[0]
	if len(either) > 1 {
		cond = "(" + strings.Join(either, " OR ") + ")"
	}
	// Arguments are appended as each part is rendered, so the parts are rendered in the order they
	// are written.
	scope := r.scope(l.SharedScope)
	var deny string
	if len(l.Deny) > 0 {
		deny = "NOT " + r.in(r.col(r.cols.Key), l.Deny)
	}
	return and(cond, scope, deny)
}

// numbered rewrites ? placeholders as $after+1, $after+2, ... A rendered condition has no ? in
// a literal.
func numbered(q string, after int) string {
	var b strings.Builder
	n := after
	for _, c := range q {
		if c == '?' {
			n++
			b.WriteString("$" + strconv.Itoa(n))
			continue
		}
		b.WriteRune(c)
	}
	return b.String()
}

var _ cascade.TypeGrants = (*Store)(nil)
