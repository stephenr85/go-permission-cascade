package laravel_test

import (
	"context"
	"testing"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/laraveltest"
	"go.laravel.com/model"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	cascade "github.com/stephenr85/go-permission-cascade"
	cascadelaravel "github.com/stephenr85/go-permission-cascade/laravel"
)

// The README's Laravel for Go quick start, as a running application: the same code, with the
// test's user guard.

func quickStartOptions() (laravel.Options, error) {
	perms, err := cascadelaravel.New(cascadelaravel.Options{})
	if err != nil {
		return laravel.Options{}, err
	}
	if err := perms.Gate().Register(cascade.Type("document"), cascade.TypeOptions{Listing: &documentColumns}); err != nil {
		return laravel.Options{}, err
	}
	return laravel.Options{
		Drivers:    []db.Driver{sqlite.Driver},
		Packages:   []laravel.Package{perms},
		Migrations: []db.Migration{{Name: "2026_01_01_000000_create_host_tables", Run: createHostTables}},
		Routes:     laravel.Routes{Web: quickStartRoutes},
	}, nil
}

func quickStartRoutes(route *routing.Router, _ *config.Config) {
	route = route.Middleware(guard, cascadelaravel.Team{Resolve: func(r *web.Request) (string, bool, error) {
		team := r.Header.Get("X-Team")
		return team, team != "", nil
	}})

	route.Get("/documents/{id}/edit", func(r *web.Request) *web.Response {
		doc, err := model.Find[Document](r, r.PathValue("id"))
		if err != nil {
			return web.Fail(err)
		}
		if err := auth.Authorize(r, cascadelaravel.Update[User](doc)); err != nil {
			return web.Fail(err)
		}
		return web.JSON(doc)
	})

	route.Get("/documents", func(r *web.Request) *web.Response {
		scope, err := cascadelaravel.Listed[Document](r, auth.User[User](r), cascade.Type("document"))
		if err != nil {
			return web.Fail(err)
		}
		docs, err := model.Query[Document]().Scope(scope).OrderBy("title").Get(r)
		if err != nil {
			return web.Fail(err)
		}
		return web.JSON(docs)
	})
}

// seedEditor gives u an editor role in team, inside one transaction.
func seedEditor(ctx context.Context, u User, team string) error {
	return db.Transaction(ctx, func(ctx context.Context) error {
		store, err := cascadelaravel.From(ctx).Store(ctx)
		if err != nil {
			return err
		}
		if err := store.CreatePermission(ctx, "document.update"); err != nil {
			return err
		}
		if err := store.CreateRole(ctx, team, "editor"); err != nil {
			return err
		}
		if err := store.GivePermissionToRole(ctx, team, "editor", "document.update"); err != nil {
			return err
		}
		return store.AssignRole(ctx, *cascadelaravel.Principal(&u), team, "editor")
	})
}

func TestQuickStart(t *testing.T) {
	opts, err := quickStartOptions()
	must(t, err)
	client := laraveltest.New(t, opts, laraveltest.Env(map[string]string{"DATABASE_URL": "sqlite::memory:"}), laraveltest.RefreshDatabase)
	a := app{Client: client, t: t, backend: "sqlite"}
	editor, owner, other := a.user(1), a.user(2), a.user(3)
	a.document(1, owner.ID, "t1", "")
	must(t, seedEditor(a.Context(), editor, "t1"))

	a.as(editor, "t1").Get("/documents/1/edit").AssertOK()
	a.as(owner, "t1").Get("/documents/1/edit").AssertOK() // the owner stewards their own document
	a.as(other, "t1").Get("/documents/1/edit").AssertForbidden()
	a.as(other, "t1").Get("/documents").AssertOK().AssertJSON([]any{})
}
