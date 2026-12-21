package sqlstore_test

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	cascade "github.com/stephenr85/go-permission-cascade"
	"github.com/stephenr85/go-permission-cascade/internal/testdb"
	"github.com/stephenr85/go-permission-cascade/sqlstore"
)

var (
	alice = cascade.Ref{Type: "user", ID: "1"}
	bob   = cascade.Ref{Type: "user", ID: "2"}
)

// counting counts the queries run through it.
type counting struct {
	sqlstore.Conn
	queries atomic.Int64
}

func (c *counting) QueryContext(ctx context.Context, q string, args ...any) (*sql.Rows, error) {
	c.queries.Add(1)
	return c.Conn.QueryContext(ctx, q, args...)
}

func newStore(t *testing.T, b testdb.Backend, cfg sqlstore.Config) (*sqlstore.Store, *sql.DB, *counting) {
	t.Helper()
	db := b.Open(t)
	c := &counting{Conn: db}
	cfg.Dialect = b.Dialect
	s, err := sqlstore.New(func(context.Context) sqlstore.Conn { return c }, cfg)
	if err != nil {
		t.Fatal(err)
	}
	must(t, s.CreateSchema(context.Background()))
	must(t, s.CreateSchema(context.Background())) // a second call is harmless
	return s, db, c
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func permits(t *testing.T, s *sqlstore.Store, p cascade.Ref, team, name string) bool {
	t.Helper()
	ok, err := s.Permits(context.Background(), p, team, team != "", name)
	must(t, err)
	return ok
}

func TestNewRefusesABadTeamColumnOrDialect(t *testing.T) {
	on := sqlstore.On(nil)
	for _, col := range []string{"team id", "team;drop", "1team", `"team"`} {
		if _, err := sqlstore.New(on, sqlstore.Config{TeamColumn: col}); err == nil {
			t.Errorf("%q accepted", col)
		}
	}
	if _, err := sqlstore.New(on, sqlstore.Config{Dialect: 9}); err == nil {
		t.Error("unknown dialect accepted")
	}
	if _, err := sqlstore.New(nil, sqlstore.Config{}); err == nil {
		t.Error("nil connection function accepted")
	}
}

func TestSchemaUsesTheConfiguredTeamColumn(t *testing.T) {
	s, err := sqlstore.New(sqlstore.On(nil), sqlstore.Config{Dialect: sqlstore.Postgres, TeamColumn: "firm_id"})
	must(t, err)
	all := strings.Join(s.Schema(), "\n")
	if strings.Contains(all, "team_id") || !strings.Contains(all, "firm_id") || !strings.Contains(all, "BIGSERIAL") {
		t.Errorf("schema:\n%s", all)
	}
}

func TestCreatingTwiceIsHarmless(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		s, db, _ := newStore(t, b, sqlstore.Config{})
		ctx := context.Background()
		for range 2 {
			must(t, s.CreatePermission(ctx, "widget.view"))
			must(t, s.CreateRole(ctx, "", "editor"))
			must(t, s.CreateRole(ctx, "1", "editor"))
			must(t, s.GivePermissionToRole(ctx, "1", "editor", "widget.view"))
			must(t, s.GivePermissionTo(ctx, alice, "1", "widget.view"))
			must(t, s.GivePermissionTo(ctx, alice, "", "widget.view"))
			must(t, s.AssignRole(ctx, alice, "1", "editor"))
		}
		for table, want := range map[string]int{"permissions": 1, "roles": 2, "role_has_permissions": 1, "model_has_permissions": 2, "model_has_roles": 1} {
			var n int
			must(t, db.QueryRow(`SELECT COUNT(*) FROM `+table).Scan(&n))
			if n != want {
				t.Errorf("%s: %d rows, want %d", table, n, want)
			}
		}
	})
}

func TestAssignRoleFindsTheTeamsRoleElseTheGlobalOne(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		s, _, _ := newStore(t, b, sqlstore.Config{})
		ctx := context.Background()
		must(t, s.CreateRole(ctx, "", "editor"))
		must(t, s.CreateRole(ctx, "1", "editor"))
		must(t, s.GivePermissionToRole(ctx, "", "editor", "widget.view"))
		must(t, s.GivePermissionToRole(ctx, "1", "editor", "widget.update"))

		must(t, s.AssignRole(ctx, alice, "1", "editor")) // team 1's own editor
		must(t, s.AssignRole(ctx, alice, "2", "editor")) // the global editor
		if !permits(t, s, alice, "1", "widget.update") || permits(t, s, alice, "1", "widget.view") {
			t.Error("team 1 should use its own editor role")
		}
		if !permits(t, s, alice, "2", "widget.view") || permits(t, s, alice, "2", "widget.update") {
			t.Error("team 2 should use the global editor role")
		}

		must(t, s.CreateRole(ctx, "1", "owner"))
		if err := s.AssignRole(ctx, bob, "2", "owner"); !errors.Is(err, sqlstore.ErrNotFound) {
			t.Errorf("a role of team 1 assigned in team 2: %v", err)
		}
		if err := s.AssignRole(ctx, bob, "", "owner"); !errors.Is(err, sqlstore.ErrNotFound) {
			t.Errorf("a role of team 1 assigned in no team: %v", err)
		}
		if err := s.GivePermissionToRole(ctx, "", "nobody", "x"); !errors.Is(err, sqlstore.ErrNotFound) {
			t.Errorf("missing role: %v", err)
		}
	})
}

func TestRolesListsWhatAPrincipalHoldsInATeam(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		s, _, _ := newStore(t, b, sqlstore.Config{})
		ctx := context.Background()
		for _, r := range []string{"viewer", "editor", "member"} {
			must(t, s.CreateRole(ctx, "", r))
		}
		must(t, s.AssignRole(ctx, alice, "1", "editor"))
		must(t, s.AssignRole(ctx, alice, "1", "viewer"))
		must(t, s.AssignRole(ctx, alice, "2", "viewer"))
		must(t, s.AssignRole(ctx, alice, "", "member"))
		for team, want := range map[string][]string{
			"1": {"editor", "member", "viewer"},
			"2": {"member", "viewer"},
			"":  {"member"},
		} {
			got, err := s.Roles(ctx, alice, team)
			must(t, err)
			if !slices.Equal(got, want) {
				t.Errorf("team %q: %v, want %v", team, got, want)
			}
		}
		must(t, s.RemoveRole(ctx, alice, "1", "viewer"))
		got, _ := s.Roles(ctx, alice, "1")
		if !slices.Equal(got, []string{"editor", "member"}) {
			t.Errorf("after RemoveRole: %v", got)
		}
		if got, _ := s.Roles(ctx, alice, "2"); !slices.Equal(got, []string{"member", "viewer"}) {
			t.Errorf("RemoveRole in team 1 touched team 2: %v", got)
		}
	})
}

// Removing a principal from a team removes every right they held there, and nothing elsewhere.
func TestRemoveFromTeamRemovesOnlyThatTeamsRights(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		s, _, _ := newStore(t, b, sqlstore.Config{TeamColumn: "firm_id"})
		ctx := context.Background()
		must(t, s.CreateRole(ctx, "", "editor"))
		must(t, s.GivePermissionToRole(ctx, "", "editor", "widget.update"))
		for _, team := range []string{"1", "2"} {
			must(t, s.AssignRole(ctx, alice, team, "editor"))
			must(t, s.GivePermissionTo(ctx, alice, team, "widget.delete"))
		}
		must(t, s.GivePermissionTo(ctx, alice, "", "widget.view"))
		must(t, s.AssignRole(ctx, bob, "1", "editor"))

		must(t, s.RemoveFromTeam(ctx, alice, "1"))

		if permits(t, s, alice, "1", "widget.update") || permits(t, s, alice, "1", "widget.delete") {
			t.Error("rights in team 1 should be gone")
		}
		if roles, _ := s.Roles(ctx, alice, "1"); len(roles) != 0 {
			t.Errorf("roles in team 1: %v", roles)
		}
		if !permits(t, s, alice, "2", "widget.update") || !permits(t, s, alice, "2", "widget.delete") {
			t.Error("rights in team 2 should stay")
		}
		if !permits(t, s, alice, "1", "widget.view") || !permits(t, s, alice, "", "widget.view") {
			t.Error("a right given in no team should stay")
		}
		if !permits(t, s, bob, "1", "widget.update") {
			t.Error("another member of team 1 should keep their rights")
		}
		if err := s.RemoveFromTeam(ctx, alice, ""); err == nil {
			t.Error("RemoveFromTeam with no team should be refused")
		}
	})
}

func TestRevokeTakesBackOnlyWhatWasGiven(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		s, _, _ := newStore(t, b, sqlstore.Config{})
		ctx := context.Background()
		must(t, s.GivePermissionTo(ctx, alice, "1", "widget.view"))
		must(t, s.GivePermissionTo(ctx, alice, "2", "widget.view"))
		must(t, s.RevokePermissionTo(ctx, alice, "1", "widget.view"))
		if permits(t, s, alice, "1", "widget.view") || !permits(t, s, alice, "2", "widget.view") {
			t.Error("revoke in team 1")
		}
		must(t, s.CreateRole(ctx, "", "editor"))
		must(t, s.GivePermissionToRole(ctx, "", "editor", "widget.update"))
		must(t, s.AssignRole(ctx, bob, "1", "editor"))
		must(t, s.RevokePermissionFromRole(ctx, "", "editor", "widget.update"))
		if permits(t, s, bob, "1", "widget.update") {
			t.Error("revoke from role")
		}
	})
}

func TestPermissionNamesUnionsDirectAndRolePermissions(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		s, _, _ := newStore(t, b, sqlstore.Config{})
		ctx := context.Background()
		must(t, s.CreateRole(ctx, "", "editor"))
		must(t, s.GivePermissionToRole(ctx, "", "editor", "widget.update"))
		must(t, s.GivePermissionToRole(ctx, "", "editor", "widget.view"))
		must(t, s.AssignRole(ctx, alice, "1", "editor"))
		must(t, s.GivePermissionTo(ctx, alice, "1", "widget.view"))
		must(t, s.GivePermissionTo(ctx, alice, "2", "widget.delete"))
		must(t, s.GivePermissionTo(ctx, alice, "", "widget.create"))
		got, err := s.PermissionNames(ctx, alice, "1", true)
		must(t, err)
		if want := []string{"widget.create", "widget.update", "widget.view"}; !slices.Equal(got, want) {
			t.Errorf("team 1: %v, want %v", got, want)
		}
		got, err = s.PermissionNames(ctx, alice, "ignored", false)
		must(t, err)
		if want := []string{"widget.create"}; !slices.Equal(got, want) {
			t.Errorf("no team: %v, want %v", got, want)
		}
	})
}

// The gate asks the store for a principal's names once per check, however many rungs it climbs.
func TestACheckLoadsPermissionNamesOnce(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		s, _, c := newStore(t, b, sqlstore.Config{})
		ctx := cascade.WithTeam(context.Background(), "1")
		g := cascade.NewGate(s)
		must(t, g.Register(cascade.Type("widget"), cascade.TypeOptions{}))
		must(t, s.GivePermissionTo(ctx, alice, "1", "widget.own.update"))
		rec := owned{key: "a", owners: []cascade.Ref{bob}}

		before := c.queries.Load()
		ok, err := g.Allows(ctx, &alice, cascade.Update, rec) // class, instance, own: all refused
		must(t, err)
		if ok {
			t.Fatal("allowed")
		}
		if n := c.queries.Load() - before; n != 1 {
			t.Errorf("%d queries for one check, want 1", n)
		}
	})
}

func TestABrokenConnectionIsAnError(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		s, db, _ := newStore(t, b, sqlstore.Config{})
		must(t, db.Close())
		ctx := context.Background()
		if _, err := s.Permits(ctx, alice, "1", true, "x"); err == nil {
			t.Error("Permits")
		}
		if _, err := s.PermissionNames(ctx, alice, "1", true); err == nil {
			t.Error("PermissionNames")
		}
		if _, err := s.Roles(ctx, alice, "1"); err == nil {
			t.Error("Roles")
		}
		if err := s.AssignRole(ctx, alice, "1", "x"); err == nil || errors.Is(err, sqlstore.ErrNotFound) {
			t.Errorf("AssignRole: %v", err)
		}
		if err := s.RemoveFromTeam(ctx, alice, "1"); err == nil {
			t.Error("RemoveFromTeam")
		}
	})
}

type owned struct {
	key    string
	owners []cascade.Ref
}

func (o owned) CascadeType() string { return "widget" }
func (o owned) CascadeKey() string  { return o.key }
func (o owned) Persisted() bool     { return true }
func (o owned) CascadeOwners(context.Context) ([]cascade.Ref, error) {
	return o.owners, nil
}
