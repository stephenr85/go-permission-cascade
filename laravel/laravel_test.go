package laravel_test

import (
	"context"
	"errors"
	"os"
	"strconv"
	"testing"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/db/postgres"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/laraveltest"
	"go.laravel.com/model"
	"go.laravel.com/routing"
	"go.laravel.com/schema"
	"go.laravel.com/web"

	cascade "github.com/stephenr85/go-permission-cascade"
	cascadelaravel "github.com/stephenr85/go-permission-cascade/laravel"
	"github.com/stephenr85/go-permission-cascade/sqlstore"
)

// --- The host: users, documents and folders. A folder hides its existence from those who may not
// see it.

type User struct {
	model.Model
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

func (u User) AuthIdentifier() string    { return strconv.FormatInt(u.ID, 10) }
func (u User) AuthPassword() string      { return "" }
func (u User) AuthRememberToken() string { return "" }

type Document struct {
	model.Model
	ID         int64   `json:"id"`
	UserID     int64   `json:"user_id"`
	TeamID     *string `json:"team_id"`
	Visibility *string `json:"visibility"`
	Title      string  `json:"title"`
}

func (d Document) CascadeType() string { return "document" }
func (d Document) CascadeKey() string  { return strconv.FormatInt(d.ID, 10) }
func (d Document) Persisted() bool     { return d.ID != 0 }
func (d Document) CascadeTeam() (string, bool) {
	if d.TeamID == nil {
		return "", false
	}
	return *d.TeamID, true
}
func (d Document) CascadeTier() string {
	if d.Visibility == nil {
		return ""
	}
	return *d.Visibility
}
func (d Document) CascadeOwners(context.Context) ([]cascade.Ref, error) {
	return []cascade.Ref{{Type: "user", ID: strconv.FormatInt(d.UserID, 10)}}, nil
}

type Folder struct {
	model.Model
	ID     int64  `json:"id"`
	UserID int64  `json:"user_id"`
	TeamID string `json:"team_id"`
}

func (f Folder) CascadeType() string         { return "folder" }
func (f Folder) CascadeKey() string          { return strconv.FormatInt(f.ID, 10) }
func (f Folder) Persisted() bool             { return f.ID != 0 }
func (f Folder) CascadeTeam() (string, bool) { return f.TeamID, true }
func (f Folder) CascadeOwners(context.Context) ([]cascade.Ref, error) {
	return []cascade.Ref{{Type: "user", ID: strconv.FormatInt(f.UserID, 10)}}, nil
}

var documentColumns = cascade.ListingColumns{Table: "documents", Key: "id", Team: "team_id",
	Owner: cascade.OwnerColumns{ID: "user_id", Is: "user"}, Tier: "visibility"}

// publicReach opens the "public" tier to everyone, guests included, and lists it to them; other
// tiers mean what the default resolver says.
type publicReach struct{ cascade.DefaultReach }

func (p *publicReach) Grants(ctx context.Context, tier string, ability cascade.GrantAbility, viewer *cascade.Ref, rec cascade.Record) (bool, error) {
	if tier == "public" {
		return ability == cascade.GrantView, nil
	}
	return p.DefaultReach.Grants(ctx, tier, ability, viewer, rec)
}

func (p *publicReach) ListableTiers(ctx context.Context, viewer *cascade.Ref) ([]string, error) {
	tiers, err := p.DefaultReach.ListableTiers(ctx, viewer)
	return append(tiers, "public"), err
}

func createHostTables(ctx context.Context) error {
	if err := schema.Create(ctx, "users", func(table *schema.Blueprint) {
		table.ID()
		table.String("name")
	}); err != nil {
		return err
	}
	if err := schema.Create(ctx, "documents", func(table *schema.Blueprint) {
		table.ID()
		table.BigInteger("user_id")
		table.String("team_id").Nullable()
		table.String("visibility").Nullable()
		table.String("title")
	}); err != nil {
		return err
	}
	return schema.Create(ctx, "folders", func(table *schema.Blueprint) {
		table.ID()
		table.BigInteger("user_id")
		table.String("team_id")
	})
}

// guard authenticates a request as the user whose id is in the X-User header, and lets a request
// without one through as a guest.
var guard = auth.Via(func(r *web.Request) (*User, error) {
	id := r.Header.Get("X-User")
	if id == "" {
		return nil, nil
	}
	u, err := model.Find[User](r, id)
	if err != nil {
		return nil, err
	}
	return &u, nil
}).Optional()

var team = cascadelaravel.Team{Resolve: func(r *web.Request) (string, bool, error) {
	t := r.Header.Get("X-Team")
	if t == "bad" {
		return "", false, web.Errorf(400, "no such team")
	}
	return t, t != "", nil
}}

func authorized(r *web.Request, ability func(context.Context, *User) error) *web.Response {
	if err := auth.Authorize(r, auth.Ability[User](ability)); err != nil {
		return web.Fail(err)
	}
	return web.Text("ok")
}

func routes(route *routing.Router, _ *config.Config) {
	route = route.Middleware(guard, team)
	route.Get("/documents/{id}/edit", func(r *web.Request) *web.Response {
		doc, err := model.Find[Document](r, r.PathValue("id"))
		if err != nil {
			return web.Fail(err)
		}
		return authorized(r, cascadelaravel.Update[User](doc))
	})
	route.Get("/documents/{id}", func(r *web.Request) *web.Response {
		doc, err := model.Find[Document](r, r.PathValue("id"))
		if err != nil {
			return web.Fail(err)
		}
		if err := auth.Authorize(r, cascadelaravel.View[User](doc)); err != nil {
			return web.Fail(err)
		}
		return web.Text(doc.Title)
	})
	route.Get("/documents/create", func(r *web.Request) *web.Response {
		return authorized(r, cascadelaravel.Create[User](cascade.Type("document")))
	})
	route.Get("/folders/{id}/edit", func(r *web.Request) *web.Response {
		f, err := model.Find[Folder](r, r.PathValue("id"))
		if err != nil {
			return web.Fail(err)
		}
		return authorized(r, cascadelaravel.Update[User](f))
	})
	// The index: the listing scope with the host's own filter and ordering.
	route.Get("/documents", func(r *web.Request) *web.Response {
		scope, err := cascadelaravel.Listed[Document](r, auth.User[User](r), cascade.Type("document"))
		if err != nil {
			return web.Fail(err)
		}
		docs, err := model.Query[Document]().Where("title", "<>", "hidden by the host").Scope(scope).OrderByDesc("id").Get(r)
		if err != nil {
			return web.Fail(err)
		}
		ids := []int64{}
		for _, d := range docs {
			ids = append(ids, d.ID)
		}
		return web.JSON(ids)
	})
	route.Get("/team", func(r *web.Request) *web.Response {
		t, ok := cascade.TeamFromContext(r)
		return web.JSON(map[string]any{"team": t, "set": ok})
	})
}

// app is a test application with the binding, on SQLite, or on PostgreSQL for backend "postgres".
type app struct {
	*laraveltest.Client
	t       *testing.T
	backend string
}

func newApp(t *testing.T, backend string) app {
	t.Helper()
	reach := &publicReach{}
	binding, err := cascadelaravel.New(cascadelaravel.Options{Gate: []cascade.GateOption{cascade.UseReach(reach)}})
	if err != nil {
		t.Fatal(err)
	}
	// Membership comes from the binding's own stores.
	reach.DefaultReach = cascade.DefaultReach{Permits: binding.Stores(), Members: binding.Stores()}
	must(t, binding.Gate().Register(cascade.Type("document"), cascade.TypeOptions{Listing: &documentColumns}))
	must(t, binding.Gate().Register(cascade.Type("folder"), cascade.TypeOptions{HideNotFound: true}))

	url := "sqlite::memory:"
	if backend == "postgres" {
		url = os.Getenv(PostgresVar)
	}
	c := laraveltest.New(t, laravel.Options{
		Drivers:    []db.Driver{sqlite.Driver, postgres.Driver},
		Packages:   []laravel.Package{binding},
		Migrations: []db.Migration{{Name: "2026_01_01_000000_create_host_tables", Run: createHostTables}},
		Routes:     laravel.Routes{Web: routes},
	}, laraveltest.Env(map[string]string{"DATABASE_URL": url}), laraveltest.RefreshDatabase)
	return app{Client: c, t: t, backend: backend}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// each runs fn on every backend: SQLite, and PostgreSQL when PostgresVar is set.
func each(t *testing.T, fn func(t *testing.T, a app)) {
	for _, b := range backends() {
		t.Run(b, func(t *testing.T) { fn(t, newApp(t, b)) })
	}
}

// store is the binding's store on the test's connection.
func (a app) store() *sqlstore.Store {
	a.t.Helper()
	ctx := a.Context()
	s, err := cascadelaravel.From(ctx).Store(ctx)
	must(a.t, err)
	return s
}

func (a app) exec(q string, args ...any) {
	a.t.Helper()
	if _, err := db.Exec(a.Context(), q, args...); err != nil {
		a.t.Fatal(err)
	}
}

func (a app) user(id int64) User {
	a.t.Helper()
	a.exec(`INSERT INTO users (id, name) VALUES (?, ?)`, id, "user "+strconv.FormatInt(id, 10))
	return User{ID: id}
}

func ptr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func (a app) document(id, owner int64, team, tier string) Document {
	a.t.Helper()
	a.exec(`INSERT INTO documents (id, user_id, team_id, visibility, title) VALUES (?, ?, ?, ?, ?)`, id, owner, ptr(team), ptr(tier), "doc "+strconv.FormatInt(id, 10))
	return Document{ID: id, UserID: owner, TeamID: ptr(team), Visibility: ptr(tier)}
}

func ref(u User) cascade.Ref { return *cascadelaravel.Principal(&u) }

// role creates role in team with permissions and assigns it to u.
func (a app) role(u User, team, role string, permissions ...string) {
	a.t.Helper()
	ctx, s := a.Context(), a.store()
	must(a.t, s.CreateRole(ctx, team, role))
	for _, p := range permissions {
		must(a.t, s.CreatePermission(ctx, p))
		must(a.t, s.GivePermissionToRole(ctx, team, role, p))
	}
	must(a.t, s.AssignRole(ctx, ref(u), team, role))
}

func (a app) as(u User, team string) *laraveltest.Client {
	c := a.WithHeader("X-User", u.AuthIdentifier())
	if team != "" {
		c = c.WithHeader("X-Team", team)
	}
	return c
}

func (a app) guest() *laraveltest.Client { return a.Client }

func TestPrincipalIsTheUsersMorphNameAndIdentifier(t *testing.T) {
	if got := cascadelaravel.Principal(&User{ID: 42}); got == nil || *got != (cascade.Ref{Type: "user", ID: "42"}) {
		t.Errorf("Principal = %v, want user 42", got)
	}
	if got := cascadelaravel.Principal[User](nil); got != nil {
		t.Errorf("Principal(nil) = %v, want a guest", got)
	}
}

// The update route answers 200 to a holder of the class permission and to a granted user, and 403
// to anyone else.
func TestUpdateRoute(t *testing.T) {
	each(t, func(t *testing.T, a app) {
		holder, granted, other, owner := a.user(1), a.user(2), a.user(3), a.user(4)
		doc := a.document(10, owner.ID, "t1", "")
		a.role(holder, "t1", "editor", "document.update")
		must(t, a.store().Grant(a.Context(), cascade.Ref{Type: "document", ID: "10"}, ref(granted), cascade.GrantManage, cascade.EffectAllow))

		edit := "/documents/" + doc.CascadeKey() + "/edit"
		a.as(holder, "t1").Get(edit).AssertOK()
		a.as(granted, "t1").Get(edit).AssertOK()
		a.as(other, "t1").Get(edit).AssertForbidden()
		a.guest().Get(edit).AssertForbidden()
	})
}

// A type that hides existence answers 404 instead of 403.
func TestUpdateRouteOnAHiddenTypeIsNotFound(t *testing.T) {
	each(t, func(t *testing.T, a app) {
		holder, other := a.user(1), a.user(2)
		a.exec(`INSERT INTO folders (id, user_id, team_id) VALUES (5, 9, 't1')`)
		a.role(holder, "t1", "editor", "folder.update")
		a.as(holder, "t1").Get("/folders/5/edit").AssertOK()
		a.as(other, "t1").Get("/folders/5/edit").AssertNotFound()
	})
}

// A guest reaches a record the resolver opens to guests through view, and is refused any other.
func TestGuestView(t *testing.T) {
	each(t, func(t *testing.T, a app) {
		owner := a.user(1)
		a.document(1, owner.ID, "t1", "public")
		a.document(2, owner.ID, "t1", cascade.TierPlatform)
		a.document(3, owner.ID, "t1", "")
		a.guest().Get("/documents/1").AssertOK().AssertSee("doc 1")
		a.guest().Get("/documents/2").AssertForbidden()
		a.guest().Get("/documents/3").AssertForbidden()
		// Through update, which is not a guest ability, the public record is refused too.
		a.guest().Get("/documents/1/edit").AssertForbidden()
		// A signed-in user reaches the platform record.
		a.as(a.user(2), "").Get("/documents/2").AssertOK()
	})
}

// The index lists the rows the listing tests of the root package expect for the same data, with
// the host's own filter and ordering applied around the scope.
func TestIndexListsWhatTheListingAllows(t *testing.T) {
	each(t, func(t *testing.T, a app) {
		viewer, member, owner, sharer := a.user(1), a.user(2), a.user(3), a.user(4)
		a.document(1, owner.ID, "t1", "")                   // another's, private, in t1
		a.document(2, member.ID, "t1", "")                  // the member's own, private
		a.document(3, owner.ID, "t1", cascade.TierTenant)   // the tenant tier of t1
		a.document(4, owner.ID, "t1", cascade.TierPlatform) // the platform tier
		a.document(5, owner.ID, "t2", "")                   // another's, in t2
		a.document(6, owner.ID, "t1", "")                   // shared with the member by a grant
		a.document(7, owner.ID, "t1", cascade.TierTenant)   // tenant, but denied to the member
		a.document(8, owner.ID, "t1", "public")             // public
		a.exec(`INSERT INTO documents (id, user_id, team_id, title) VALUES (9, ?, 't1', 'hidden by the host')`, owner.ID)
		s, ctx := a.store(), a.Context()

		// {type}.view lists every row of the team ("returns all records with an unqualified view
		// permission"), and none of another team's.
		a.role(viewer, "t1", "reader", "document.view")
		a.as(viewer, "t1").Get("/documents").AssertOK().AssertJSON([]int64{8, 7, 6, 4, 3, 2, 1})

		// A member with own.view lists its own rows, the tiers it reaches and its allow grants, less
		// its deny grants ("includes own records ... on top of the tier set", "includes records shared
		// by a direct allow grant", "subtracts a deny grant from the shared set").
		a.role(member, "t1", "member", "document.own.view")
		must(t, s.Grant(ctx, cascade.Ref{Type: "document", ID: "6"}, ref(member), cascade.GrantView, cascade.EffectAllow))
		must(t, s.Grant(ctx, cascade.Ref{Type: "document", ID: "7"}, ref(member), cascade.GrantView, cascade.EffectDeny))
		must(t, s.Grant(ctx, cascade.Ref{Type: "document", ID: "2"}, ref(member), cascade.GrantView, cascade.EffectDeny))
		a.as(member, "t1").Get("/documents").AssertOK().AssertJSON([]int64{8, 6, 4, 3, 2})

		// One who holds nothing and is in no team lists the platform and public tiers.
		a.as(sharer, "t1").Get("/documents").AssertOK().AssertJSON([]int64{8, 4})
		// A guest lists the public tier only.
		a.guest().Get("/documents").AssertOK().AssertJSON([]int64{8})
	})
}

// The team middleware puts the team on the context, and a permission held in another team does
// not count. On a record the record's own team decides (the root package's rule), so the context's
// team is what decides an ability on a type.
func TestTeamMiddleware(t *testing.T) {
	each(t, func(t *testing.T, a app) {
		a.guest().Get("/team").AssertOK().AssertJSON(map[string]any{"team": "", "set": false})
		a.guest().WithHeader("X-Team", "t9").Get("/team").AssertOK().AssertJSON(map[string]any{"team": "t9", "set": true})
		a.guest().WithHeader("X-Team", "bad").Get("/team").AssertBadRequest()

		writer := a.user(1)
		a.role(writer, "t1", "writer", "document.create")
		a.as(writer, "t1").Get("/documents/create").AssertOK()
		a.as(writer, "t2").Get("/documents/create").AssertForbidden()
		a.as(writer, "").Get("/documents/create").AssertForbidden()

		editor := a.user(2)
		a.role(editor, "t1", "editor", "document.update")
		doc := a.document(1, 99, "t2", "")
		edit := "/documents/" + doc.CascadeKey() + "/edit"
		a.as(editor, "t1").Get(edit).AssertForbidden()
		a.as(editor, "t2").Get(edit).AssertForbidden()
		a.role(editor, "t2", "editor", "document.update")
		a.as(editor, "t2").Get(edit).AssertOK()
	})
}

// The store writes on the context's connection, so a write inside db.Transaction that rolls back
// leaves nothing behind, and one that commits stays.
func TestStoreWritesJoinTheTransaction(t *testing.T) {
	each(t, func(t *testing.T, a app) {
		u := a.user(1)
		on := cascade.Ref{Type: "document", ID: "1"}
		rollBack := errors.New("roll back")
		err := db.Transaction(a.Context(), func(ctx context.Context) error {
			s, err := cascadelaravel.From(ctx).Store(ctx)
			if err != nil {
				return err
			}
			if err := s.Grant(ctx, on, ref(u), cascade.GrantView, cascade.EffectAllow); err != nil {
				return err
			}
			if err := s.CreatePermission(ctx, "document.view"); err != nil {
				return err
			}
			return rollBack
		})
		if !errors.Is(err, rollBack) {
			t.Fatalf("Transaction = %v", err)
		}
		a.AssertDatabaseCount("access_grants", 0).AssertDatabaseCount("permissions", 0)

		must(t, db.Transaction(a.Context(), func(ctx context.Context) error {
			s, err := cascadelaravel.From(ctx).Store(ctx)
			if err != nil {
				return err
			}
			return s.Grant(ctx, on, ref(u), cascade.GrantView, cascade.EffectAllow)
		}))
		a.AssertDatabaseCount("access_grants", 1)
	})
}

// A failure of the store comes back from the ability as an error, not as a refusal.
func TestAStoreFailureIsAnError(t *testing.T) {
	each(t, func(t *testing.T, a app) {
		u := a.user(1)
		a.exec(`DROP TABLE model_has_roles`)
		ctx := auth.WithUser(a.Context(), &u)
		err := auth.Authorize(ctx, cascadelaravel.Update[User](Document{ID: 1, UserID: 2}))
		var denial *auth.Denial
		if err == nil || errors.As(err, &denial) {
			t.Errorf("Authorize = %v, want the store's error", err)
		}
	})
}
