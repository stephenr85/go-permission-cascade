package cascade_test

import (
	"context"
	"database/sql"
	"testing"

	cascade "github.com/stephenr85/go-permission-cascade"
	"github.com/stephenr85/go-permission-cascade/internal/testdb"
	"github.com/stephenr85/go-permission-cascade/sqlstore"
)

// env is a gate on a real store, with fixture tables for three owner shapes, after the PHP fixtures:
//
//   - widget: a single owner column (Widget, HasUserId);
//   - gadget: an owner list read from a userables table (Gadget, HasUser);
//   - stamp: a type-and-id owner pair (Stamp, HasMorphUser).
type env struct {
	db    *sql.DB
	store *sqlstore.Store
	gate  *cascade.Gate
}

func newEnv(t *testing.T, b testdb.Backend, cfg sqlstore.Config) *env {
	t.Helper()
	db := b.Open(t)
	cfg.Dialect = b.Dialect
	store, err := sqlstore.New(sqlstore.On(db), cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := store.CreateSchema(ctx); err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{
		`CREATE TABLE userables (user_type VARCHAR(255), user_id VARCHAR(255), userable_type VARCHAR(255), userable_id VARCHAR(255))`,
	} {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	g := cascade.NewGate(store)
	for _, typ := range []string{"widget", "gadget", "stamp"} {
		if err := g.Register(cascade.Type(typ), cascade.TypeOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	return &env{db: db, store: store, gate: g}
}

func (e *env) grant(t *testing.T, p *cascade.Ref, team, name string) {
	t.Helper()
	if err := e.store.GivePermissionTo(context.Background(), *p, team, name); err != nil {
		t.Fatal(err)
	}
}

// allowsIn asks the gate in team ("" for none) and fails the test on an error.
func (e *env) allowsIn(t *testing.T, team string, p *cascade.Ref, a cascade.Ability, subject any) bool {
	t.Helper()
	ctx := context.Background()
	if team != "" {
		ctx = cascade.WithTeam(ctx, team)
	}
	ok, err := e.gate.Allows(ctx, p, a, subject)
	if err != nil {
		t.Fatalf("%s: %v", a, err)
	}
	return ok
}

// widget is owned through a single owner column.
type widget struct {
	id, userID string
	saved      bool
}

func (w widget) CascadeType() string { return "widget" }
func (w widget) CascadeKey() string  { return w.id }
func (w widget) Persisted() bool     { return w.saved }
func (w widget) CascadeOwners(context.Context) ([]cascade.Ref, error) {
	if w.userID == "" {
		return nil, nil
	}
	return []cascade.Ref{{Type: "user", ID: w.userID}}, nil
}

// gadget is owned through a membership list in userables, read when asked.
type gadget struct {
	id    string
	saved bool
	db    *sql.DB
	loads *int
	// preloaded stands in for a loaded owner relation on an unsaved model; the cascade must never
	// see it, because it asks only persisted records for owners.
	preloaded []cascade.Ref
}

func (g gadget) CascadeType() string { return "gadget" }
func (g gadget) CascadeKey() string  { return g.id }
func (g gadget) Persisted() bool     { return g.saved }
func (g gadget) CascadeOwners(ctx context.Context) ([]cascade.Ref, error) {
	if g.loads != nil {
		*g.loads++
	}
	if g.preloaded != nil {
		return g.preloaded, nil
	}
	rows, err := g.db.QueryContext(ctx, `SELECT user_type, user_id FROM userables WHERE userable_type = 'gadget' AND userable_id = '`+g.id+`'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []cascade.Ref
	for rows.Next() {
		var r cascade.Ref
		if err := rows.Scan(&r.Type, &r.ID); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (e *env) gadget(t *testing.T, id string, owners ...*cascade.Ref) gadget {
	t.Helper()
	for _, o := range owners {
		if _, err := e.db.Exec(`INSERT INTO userables (user_type, user_id, userable_type, userable_id) VALUES ('` + o.Type + `', '` + o.ID + `', 'gadget', '` + id + `')`); err != nil {
			t.Fatal(err)
		}
	}
	return gadget{id: id, saved: true, db: e.db}
}

// stamp is owned through a type-and-id owner pair.
type stamp struct {
	id, userType, userID string
	saved                bool
}

func (s stamp) CascadeType() string { return "stamp" }
func (s stamp) CascadeKey() string  { return s.id }
func (s stamp) Persisted() bool     { return s.saved }
func (s stamp) CascadeOwners(context.Context) ([]cascade.Ref, error) {
	return []cascade.Ref{{Type: s.userType, ID: s.userID}}, nil
}
