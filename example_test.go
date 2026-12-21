package cascade_test

import (
	"context"
	"database/sql"
	"fmt"
	"strings"

	_ "modernc.org/sqlite" // the "sqlite" database/sql driver

	cascade "github.com/stephenr85/go-permission-cascade"
	"github.com/stephenr85/go-permission-cascade/sqlstore"
)

// Project is a record of the host's: it belongs to one organization (its team), has one owner,
// and has a reach tier ("" for private, or cascade.TierTenant for every member of its organization).
type Project struct {
	ID    int64
	Name  string
	Org   string
	Owner string
	Tier  string
}

// The record interfaces the cascade reads.

func (p Project) CascadeType() string         { return "project" }
func (p Project) CascadeKey() string          { return fmt.Sprint(p.ID) }
func (p Project) Persisted() bool             { return p.ID != 0 }
func (p Project) CascadeTeam() (string, bool) { return p.Org, true }
func (p Project) CascadeTier() string         { return p.Tier }
func (p Project) CascadeOwners(context.Context) ([]cascade.Ref, error) {
	return []cascade.Ref{person(p.Owner)}, nil
}

func person(id string) cascade.Ref { return cascade.Ref{Type: "user", ID: id} }

// projectColumns tell the gate where a project's team, owner and tier live, for listings.
var projectColumns = cascade.ListingColumns{
	Table: "projects", Key: "id", Team: "org_id", Tier: "tier",
	Owner: cascade.OwnerColumns{ID: "owner_id", Is: "user"},
}

// Two organizations, north and south, with projects, roles and grants, and what each person may do.
func Example() {
	ctx := context.Background()
	db, err := sql.Open("sqlite", "file::memory:")
	check(err)
	db.SetMaxOpenConns(1) // an in-memory SQLite database lives in one connection

	// The store keeps roles, permissions and grants in the host's database.
	store, err := sqlstore.New(sqlstore.On(db), sqlstore.Config{Dialect: sqlstore.SQLite, TeamColumn: "org_id"})
	check(err)
	check(store.CreateSchema(ctx))

	// The gate answers checks and listings from the store.
	gate := cascade.NewGate(store, cascade.UseGrants(store))
	check(gate.Register(cascade.Type("project"), cascade.TypeOptions{Listing: &projectColumns}))

	// Roles are per organization. An org-admin holds the class permissions on projects; a member
	// holds none, and is a member of the organization by holding a role in it.
	for _, org := range []string{"north", "south"} {
		check(store.CreateRole(ctx, org, "org-admin"))
		check(store.CreateRole(ctx, org, "member"))
		for _, p := range []string{"project.view", "project.update", "project.delete"} {
			check(store.CreatePermission(ctx, p))
			check(store.GivePermissionToRole(ctx, org, "org-admin", p))
		}
	}
	check(store.AssignRole(ctx, person("ada"), "north", "org-admin"))
	check(store.AssignRole(ctx, person("ben"), "north", "member"))
	check(store.AssignRole(ctx, person("dee"), "north", "member"))
	check(store.AssignRole(ctx, person("eve"), "south", "org-admin"))

	projects := []Project{
		{1, "launch", "north", "dee", ""},                   // private, shared with ben below
		{2, "handbook", "north", "dee", cascade.TierTenant}, // org-wide
		{3, "payroll", "north", "dee", cascade.TierTenant},  // org-wide, but walled off from ben
		{4, "drafts", "north", "dee", ""},                   // private
		{5, "harbor", "south", "eve", ""},                   // another organization's
	}
	_, err = db.ExecContext(ctx, `CREATE TABLE projects (id INTEGER PRIMARY KEY, name TEXT, org_id TEXT, owner_id TEXT, tier TEXT)`)
	check(err)
	for _, p := range projects {
		_, err = db.ExecContext(ctx, `INSERT INTO projects VALUES (?, ?, ?, ?, ?)`, p.ID, p.Name, p.Org, p.Owner, p.Tier)
		check(err)
	}

	// Grants share one record with one person: launch with ben, and a deny walls payroll off from him.
	check(store.Grant(ctx, cascade.Ref{Type: "project", ID: "1"}, person("ben"), cascade.GrantView, cascade.EffectAllow))
	check(store.Grant(ctx, cascade.Ref{Type: "project", ID: "3"}, person("ben"), cascade.GrantView, cascade.EffectDeny))

	// may names the projects on which principal holds ability.
	may := func(principal *cascade.Ref, ability cascade.Ability) string {
		var names []string
		for _, p := range projects {
			d, err := gate.Check(ctx, principal, ability, p)
			check(err)
			if d.Allowed() {
				names = append(names, p.Name)
			}
		}
		return join(names)
	}

	// lists names the projects principal's index page shows in org: the gate's listing, rendered as
	// a condition on the host's own query.
	lists := func(principal *cascade.Ref, org string) string {
		ctx := cascade.WithTeam(ctx, org)
		listing, err := gate.Listing(ctx, principal, cascade.Type("project"))
		check(err)
		cond, args, err := store.Condition(listing, 0)
		check(err)
		rows, err := db.QueryContext(ctx, `SELECT name FROM projects WHERE `+cond+` ORDER BY id`, args...)
		check(err)
		defer rows.Close()
		var names []string
		for rows.Next() {
			var name string
			check(rows.Scan(&name))
			names = append(names, name)
		}
		check(rows.Err())
		return join(names)
	}

	for _, p := range []struct{ id, org string }{{"ada", "north"}, {"ben", "north"}, {"dee", "north"}, {"eve", "south"}} {
		who := person(p.id)
		fmt.Printf("%s views: %s\n", p.id, may(&who, cascade.View))
		fmt.Printf("%s updates: %s\n", p.id, may(&who, cascade.Update))
		fmt.Printf("%s lists in %s: %s\n", p.id, p.org, lists(&who, p.org))
	}
	fmt.Printf("a guest views: %s\n", may(nil, cascade.View))
	fmt.Printf("a guest lists in north: %s\n", lists(nil, "north"))

	// Output:
	// ada views: launch handbook payroll drafts
	// ada updates: launch handbook payroll drafts
	// ada lists in north: launch handbook payroll drafts
	// ben views: launch handbook
	// ben updates: nothing
	// ben lists in north: launch handbook
	// dee views: launch handbook payroll drafts
	// dee updates: launch handbook payroll drafts
	// dee lists in north: launch handbook payroll drafts
	// eve views: harbor
	// eve updates: harbor
	// eve lists in south: harbor
	// a guest views: nothing
	// a guest lists in north: nothing
}

func join(names []string) string {
	if len(names) == 0 {
		return "nothing"
	}
	return strings.Join(names, " ")
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}
