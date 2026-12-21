package sqlstore_test

import (
	"slices"
	"testing"

	cascade "github.com/stephenr85/go-permission-cascade"
	"github.com/stephenr85/go-permission-cascade/sqlstore"
)

var listingCols = cascade.ListingColumns{Table: "notes", Key: "id", Team: "team_id",
	Owner: cascade.OwnerColumns{ID: "user_id", Type: "user_type"}, Tier: "visibility", Listed: "listed"}

func store(t *testing.T, d sqlstore.Dialect) *sqlstore.Store {
	t.Helper()
	s, err := sqlstore.New(sqlstore.On(nil), sqlstore.Config{Dialect: d})
	must(t, err)
	return s
}

// A listing with every branch, as SQLite and PostgreSQL get it: the same condition with ? or
// numbered placeholders, after the host's own, and its arguments in their order.
func TestConditionText(t *testing.T) {
	l := cascade.Listing{
		Type: "note", Columns: listingCols, Team: "7", HasTeam: true,
		All: true, AllScope: cascade.InTeam,
		Owner: &alice, OwnerScope: cascade.AnyTeam,
		Tiers: []string{"tenant", "platform"}, Allow: []string{"3"}, Deny: []string{"4", "5"}, SharedScope: cascade.InTeam,
	}
	const sqlite = `((notes.team_id = ? OR notes.team_id IS NULL)` +
		` OR (notes.user_type = ? AND notes.user_id = ?)` +
		` OR (((notes.visibility IN (?, ?) AND (notes.listed IS NULL OR notes.listed = TRUE)) OR notes.id IN (?))` +
		` AND (notes.team_id = ? OR notes.team_id IS NULL) AND NOT notes.id IN (?, ?)))`
	const postgres = `((notes.team_id = $3 OR notes.team_id IS NULL)` +
		` OR (notes.user_type = $4 AND notes.user_id = $5)` +
		` OR (((notes.visibility IN ($6, $7) AND (notes.listed IS NULL OR notes.listed = TRUE)) OR notes.id IN ($8))` +
		` AND (notes.team_id = $9 OR notes.team_id IS NULL) AND NOT notes.id IN ($10, $11)))`
	wantArgs := []any{"7", alice.Type, alice.ID, "tenant", "platform", "3", "7", "4", "5"}
	for d, want := range map[sqlstore.Dialect]string{sqlstore.SQLite: sqlite, sqlstore.Postgres: postgres} {
		cond, args, err := store(t, d).Condition(l, 2)
		must(t, err)
		if cond != want {
			t.Errorf("dialect %d:\n got %s\nwant %s", d, cond, want)
		}
		if !slices.Equal(args, wantArgs) {
			t.Errorf("dialect %d: args %v, want %v", d, args, wantArgs)
		}
	}
}

func TestConditionShapes(t *testing.T) {
	through := listingCols
	through.Owner.Through = &cascade.OwnerTable{Name: "note_users", Record: "note_id", RecordType: "note_type"}
	single := cascade.ListingColumns{Table: "notes", Key: "id", Owner: cascade.OwnerColumns{ID: "user_id", Is: "user"}}
	cases := []struct {
		name string
		l    cascade.Listing
		want string
		args []any
	}{
		{"nothing", cascade.Listing{Columns: listingCols}, "1 = 0", nil},
		{"everything", cascade.Listing{Columns: listingCols, All: true}, "1 = 1", nil},
		{"everything with no team column", cascade.Listing{Columns: single, All: true, AllScope: cascade.InTeam}, "1 = 1", nil},
		{"all outside a team", cascade.Listing{Columns: listingCols, All: true, AllScope: cascade.InTeam}, "notes.team_id IS NULL", nil},
		{"no team", cascade.Listing{Columns: listingCols, Tiers: []string{"platform"}, SharedScope: cascade.NoTeam},
			"((notes.visibility IN (?) AND (notes.listed IS NULL OR notes.listed = TRUE)) AND notes.team_id IS NULL)", []any{"platform"}},
		{"single owner column", cascade.Listing{Columns: single, Owner: &alice}, "notes.user_id = ?", []any{alice.ID}},
		{"owners through a table", cascade.Listing{Type: "note", Columns: through, Owner: &alice},
			"EXISTS (SELECT 1 FROM note_users WHERE note_users.note_id = notes.id AND note_users.note_type = ? AND note_users.user_type = ? AND note_users.user_id = ?)",
			[]any{"note", alice.Type, alice.ID}},
		{"allow only", cascade.Listing{Columns: single, Allow: []string{"1", "2"}, Deny: []string{"2"}},
			"(notes.id IN (?, ?) AND NOT notes.id IN (?))", []any{"1", "2", "2"}},
		{"a deny alone lists nothing", cascade.Listing{Columns: single, Deny: []string{"2"}}, "1 = 0", nil},
		{"tiers with no tier column", cascade.Listing{Columns: single, Tiers: []string{"platform"}}, "1 = 0", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cond, args, err := store(t, sqlstore.SQLite).Condition(c.l, 0)
			must(t, err)
			if cond != c.want || !slices.Equal(args, c.args) {
				t.Errorf("got %s %v\nwant %s %v", cond, args, c.want, c.args)
			}
		})
	}
}

// Condition renders nothing from a listing whose columns are not plain identifiers, though the gate
// checks them at registration: a listing can be built by hand.
func TestConditionRefusesColumnsThatAreNotIdentifiers(t *testing.T) {
	bad := map[string]func(c *cascade.ListingColumns){
		"no table":    func(c *cascade.ListingColumns) { c.Table = "" },
		"no key":      func(c *cascade.ListingColumns) { c.Key = "" },
		"table":       func(c *cascade.ListingColumns) { c.Table = "notes n" },
		"key":         func(c *cascade.ListingColumns) { c.Key = "id) OR (1=1" },
		"team":        func(c *cascade.ListingColumns) { c.Team = "team_id--" },
		"tier":        func(c *cascade.ListingColumns) { c.Tier = "a.b" },
		"listed":      func(c *cascade.ListingColumns) { c.Listed = "listed;" },
		"owner id":    func(c *cascade.ListingColumns) { c.Owner.ID = "'x'" },
		"owner type":  func(c *cascade.ListingColumns) { c.Owner.Type = "type " },
		"join table":  func(c *cascade.ListingColumns) { c.Owner.Through = &cascade.OwnerTable{Name: "j;", Record: "r"} },
		"join record": func(c *cascade.ListingColumns) { c.Owner.Through = &cascade.OwnerTable{Name: "j", Record: "r r"} },
		"join type": func(c *cascade.ListingColumns) {
			c.Owner.Through = &cascade.OwnerTable{Name: "j", Record: "r", RecordType: "é"}
		},
	}
	for name, spoil := range bad {
		t.Run(name, func(t *testing.T) {
			cols := listingCols
			spoil(&cols)
			if cond, _, err := store(t, sqlstore.SQLite).Condition(cascade.Listing{Columns: cols, All: true}, 0); err == nil {
				t.Errorf("rendered %q", cond)
			}
		})
	}
}
