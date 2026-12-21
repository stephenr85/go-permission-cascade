// Package laravel binds the cascade to a Laravel for Go application (go.laravel.com): migrations
// that create the store's tables, a store on the context's connection, the principal from the
// application's user model, auth abilities for the standard verbs, the listing as a model scope, and
// a middleware that puts the team on the request.
//
// It is the only package of the module that imports go.laravel.com; a program that imports only
// cascade and sqlstore does not build it.
//
// Build the binding, register the gate's types, and install it as one of the application's packages:
//
//	perms, err := cascadelaravel.New(cascadelaravel.Options{})
//	err = perms.Gate().Register(cascade.Type("document"), cascade.TypeOptions{Listing: &documentColumns})
//	app, err := laravel.New(laravel.Options{Packages: []laravel.Package{perms}, ...})
//
// A handler authorizes with the abilities, and lists with the scope:
//
//	if err := auth.Authorize(r, cascadelaravel.Update[models.User](doc)); err != nil {
//		return web.Fail(err)
//	}
//	scope, err := cascadelaravel.Listed[models.Document](r, auth.User[models.User](r), cascade.Type("document"))
//	docs, err := model.Query[models.Document]().Scope(scope).OrderBy("title").Get(r)
//
// Seed and change roles, permissions and grants with the store on the request's connection
// ([Binding.Store]); its writes commit and roll back with db.Transaction.
package laravel

import (
	"context"
	"fmt"

	fw "go.laravel.com"
	"go.laravel.com/db"

	cascade "github.com/stephenr85/go-permission-cascade"
	"github.com/stephenr85/go-permission-cascade/sqlstore"
)

// Options configure a [Binding].
type Options struct {
	// TeamColumn names the team column of the store's tables, "team_id" when empty. The migrations
	// and the stores use it alike.
	TeamColumn string
	// Gate are options for the gate beyond its permits and grants, which are the binding's store,
	// such as [cascade.UseReach].
	Gate []cascade.GateOption
}

// Binding is the cascade installed in an application: a [cascade.Gate] whose permits and grants
// are read on the connection of each check's context. Install it in laravel.Options.Packages; its
// Register adds the store's migrations and the binding itself as the application's services, which
// [From] finds.
type Binding struct {
	team   string
	stores Stores
	gate   *cascade.Gate
}

// New builds a binding. Register the gate's types on [Binding.Gate] before the application serves.
func New(opts Options) (*Binding, error) {
	team := opts.TeamColumn
	if team == "" {
		team = "team_id"
	}
	stores := Stores{}
	for _, d := range []sqlstore.Dialect{sqlstore.SQLite, sqlstore.Postgres} {
		s, err := sqlstore.New(connection, sqlstore.Config{Dialect: d, TeamColumn: team})
		if err != nil {
			return nil, err
		}
		if d == sqlstore.Postgres {
			stores.postgres = s
		} else {
			stores.sqlite = s
		}
	}
	b := &Binding{team: team, stores: stores}
	b.gate = cascade.NewGate(stores, append([]cascade.GateOption{cascade.UseGrants(stores)}, opts.Gate...)...)
	return b, nil
}

// connection is the store's connection: the context's transaction, its named connection or the
// application's database.
func connection(ctx context.Context) sqlstore.Conn { return db.From(ctx) }

// Register implements laravel.Package: it adds the store's migrations, and the binding as the
// application's services. Calling it again registers the same things.
func (b *Binding) Register(app *fw.Registrar) error {
	app.Migrations(b.Migrations()...)
	app.Services(b)
	return nil
}

// From returns the binding installed in ctx's application. It panics when ctx carries no
// application, or the application has no binding.
func From(ctx context.Context) *Binding { return fw.ServicesOf[*Binding](ctx) }

// Gate returns the binding's gate.
func (b *Binding) Gate() *cascade.Gate { return b.gate }

// Stores returns the binding's stores, which answer the gate on the connection of each call's
// context.
func (b *Binding) Stores() Stores { return b.stores }

// Store returns the store for ctx's connection, for writes: roles, permissions, members and grants.
// Its writes run on db.From(ctx), so inside db.Transaction they commit or roll back with the
// transaction.
func (b *Binding) Store(ctx context.Context) (*sqlstore.Store, error) { return b.stores.For(ctx) }

// Stores answers the gate on the connection of each call's context, with the store of that
// connection's dialect. It implements every store interface the gate asks for.
type Stores struct {
	sqlite, postgres *sqlstore.Store
}

// For returns the store for ctx's connection. MySQL and MariaDB are not supported.
func (s Stores) For(ctx context.Context) (*sqlstore.Store, error) {
	switch d := db.From(ctx).Dialect(); d {
	case db.SQLite:
		return s.sqlite, nil
	case db.Postgres:
		return s.postgres, nil
	default:
		return nil, fmt.Errorf("cascade/laravel: the connection's dialect (%d) is not supported: use SQLite or PostgreSQL", d)
	}
}

// Permits implements [cascade.Permits].
func (s Stores) Permits(ctx context.Context, principal cascade.Ref, team string, hasTeam bool, name string) (bool, error) {
	st, err := s.For(ctx)
	if err != nil {
		return false, err
	}
	return st.Permits(ctx, principal, team, hasTeam, name)
}

// PermissionNames implements [cascade.PermissionLister].
func (s Stores) PermissionNames(ctx context.Context, principal cascade.Ref, team string, hasTeam bool) ([]string, error) {
	st, err := s.For(ctx)
	if err != nil {
		return nil, err
	}
	return st.PermissionNames(ctx, principal, team, hasTeam)
}

// IsMember implements [cascade.TeamMembership].
func (s Stores) IsMember(ctx context.Context, principal cascade.Ref, team string) (bool, error) {
	st, err := s.For(ctx)
	if err != nil {
		return false, err
	}
	return st.IsMember(ctx, principal, team)
}

// GrantsFor implements [cascade.GrantSource].
func (s Stores) GrantsFor(ctx context.Context, principal cascade.Ref, team string, hasTeam bool, chain []cascade.Ref) ([]cascade.Grant, error) {
	st, err := s.For(ctx)
	if err != nil {
		return nil, err
	}
	return st.GrantsFor(ctx, principal, team, hasTeam, chain)
}

// GrantsOnType implements [cascade.TypeGrants].
func (s Stores) GrantsOnType(ctx context.Context, principal cascade.Ref, team string, hasTeam bool, typ string) ([]cascade.Grant, error) {
	st, err := s.For(ctx)
	if err != nil {
		return nil, err
	}
	return st.GrantsOnType(ctx, principal, team, hasTeam, typ)
}
