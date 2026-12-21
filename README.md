# go-permission-cascade

Authorization for Go applications whose records belong to teams, have owners, and are sometimes
shared. It answers two questions:

- **May this person do this to this record?** (`Gate.Check`: allow, forbid, or not found)
- **Which rows of this table may this person list?** (`Gate.Listing`, rendered as a SQL condition
  for your own query)

Both answers come from the same rules, so a row appears in a listing when, and only when, opening
it would be allowed (with two exceptions for container-inherited access, listed below).

It is a port of the PHP package
[laravel-permission-cascade](https://github.com/stephenr85/laravel-permission-cascade). You do
not need to know that package to use this one; this page describes everything on its own terms.

```sh
go get github.com/stephenr85/go-permission-cascade
```

## The three packages

| Package | Import | Use it when |
|---|---|---|
| `cascade` | `github.com/stephenr85/go-permission-cascade` | Always. The rules: the gate, the four rungs, grants, tiers, listings. Standard library only, so you can back it with any store by implementing `Permits` and `GrantSource`. |
| `sqlstore` | `github.com/stephenr85/go-permission-cascade/sqlstore` | You keep roles, permissions and grants in SQLite or PostgreSQL through `database/sql`. It creates its own tables, implements the gate's seams, and renders a listing as a `WHERE` condition. |
| `laravel` | `github.com/stephenr85/go-permission-cascade/laravel` | Your application is built on [Laravel for Go](https://go.laravel.com). It registers the store's migrations, gives each request a store on its database connection, and adds authorization helpers, a listing scope for model queries, and team middleware. It is the only package that imports `go.laravel.com`. |

## The model

A **principal** is a `cascade.Ref`: a type and an id, such as `{Type: "user", ID: "42"}`. A nil
`*Ref` is a guest.

A **record** is any value you register a type for. It always names its type (`CascadeType`), its
key (`CascadeKey`) and whether it has been saved (`Persisted`). It may also implement:

| Interface | Method | Meaning |
|---|---|---|
| `Teamed` | `CascadeTeam() (string, bool)` | The team the record belongs to. |
| `Owned` | `CascadeOwners(ctx) ([]Ref, error)` | Who owns it. |
| `Visible` | `CascadeTier() string` | Its reach tier: who it is open to beyond its owners. |
| `Contained` | `CascadeContainers(ctx) ([]Record, error)` | The records it sits inside, nearest first, such as a folder. |

A **team** is the scope roles and permissions are held in. A check runs in the record's own team
when the record names one, else in the team on the context (`cascade.WithTeam`), else in none.

**Permission names** are derived from the record type: `project.update` (every project),
`project.7.update` (project 7), `project.own.update` (projects the principal owns). The seven
standard abilities are `viewAny`, `view`, `create`, `update`, `delete`, `restore` and
`forceDelete`.

## The four rungs

A check for a standard ability climbs four rungs and stops at the first that allows:

1. **Class.** The principal holds `{type}.{action}` in the check's team.
2. **Instance.** The principal holds `{type}.{key}.{action}` for this one record.
3. **Own.** The principal is among the record's owners and holds `{type}.own.{action}`.
4. **Shared.** None of those held, so the record's sharing decides, in this order:
   1. *Steward.* An owner of a record whose type has stewardship may do everything to it with no
      permission at all. Stewardship is on by default for types whose records are `Visible`. A
      record with no owners takes its steward from its nearest container that has one.
   2. *Grants.* An explicit grant on the record, or on one of its containers, to the principal or
      to a role the principal holds in the check's team.
   3. *Tier.* The record's reach tier, read by the gate's reach resolver.

`create` asks only `{type}.create`. `viewAny` accepts `{type}.view` or `{type}.own.view`. A record
that is not yet saved is answered from class permissions alone.

Before the rungs, hooks added with `Gate.Before` may decide any check. Abilities outside the
standard seven are defined by name with `Gate.Define`. A type may also be registered with its own
policy, or with per-ability overrides.

### Grants, in plain words

- A grant gives **view** or **manage**, and either **allows** or **denies**. Manage includes view:
  an allow of manage also allows view, and a deny of view also denies manage.
- Viewing asks for view; every other ability asks for manage.
- The **nearest** record with a grant that covers the ability decides. A grant on the record
  beats one on its folder, and one on the folder beats one on the folder's folder.
- At that nearest level, a **deny beats an allow**.
- A deny only takes away what grants and tiers would give. It never refuses someone who holds a
  class, instance or own permission, and it never refuses the record's steward.

### Tiers, in plain words

The default reach resolver knows three tiers. Every other tier, including none, opens nothing.

- `private`: only the steward and grants.
- `tenant`: every member of the record's team may view it. A member is anyone assigned a role in
  that team. A record with no team is open to everyone signed in.
- `platform`: everyone signed in may view it; holders of `platform.manage` may manage it.

A guest is never let in by the default resolver. Supply your own resolver (`cascade.UseReach`, or
per type in `TypeOptions.Reach`) to define other tiers, such as a public one.

A tier can only add access. Because it is the last step, a deny grant on the record walls it off
from one person even when the tier opens it to everyone else.

## A worked example

[`example_test.go`](example_test.go) is a runnable example that `go test` checks against its
printed output. It has two organizations, `north` and `south`, as teams. Each has an `org-admin`
role holding `project.view`, `project.update` and `project.delete`, and a `member` role holding
nothing. The `member` role still makes its holders members of the organization, for the `tenant`
tier.

```go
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
```

Projects are teamed, owned and visible. Dee owns the four `north` projects. Launch is shared with
Ben by an allow grant. Handbook and payroll are open to the whole organization, but a deny walls
payroll off from Ben:

```go
projects := []Project{
	{1, "launch", "north", "dee", ""},                   // private, shared with ben below
	{2, "handbook", "north", "dee", cascade.TierTenant}, // org-wide
	{3, "payroll", "north", "dee", cascade.TierTenant},  // org-wide, but walled off from ben
	{4, "drafts", "north", "dee", ""},                   // private
	{5, "harbor", "south", "eve", ""},                   // another organization's
}
```

```go
check(store.Grant(ctx, cascade.Ref{Type: "project", ID: "1"}, person("ben"), cascade.GrantView, cascade.EffectAllow))
check(store.Grant(ctx, cascade.Ref{Type: "project", ID: "3"}, person("ben"), cascade.GrantView, cascade.EffectDeny))
```

What each person may view, update and list:

```text
ada views: launch handbook payroll drafts
ada updates: launch handbook payroll drafts
ada lists in north: launch handbook payroll drafts
ben views: launch handbook
ben updates: nothing
ben lists in north: launch handbook
dee views: launch handbook payroll drafts
dee updates: launch handbook payroll drafts
dee lists in north: launch handbook payroll drafts
eve views: harbor
eve updates: harbor
eve lists in south: harbor
a guest views: nothing
a guest lists in north: nothing
```

- Ada, an org admin, updates every project of `north` and none of `south`'s (class rung, in the
  record's own team).
- Ben, a member, views the project shared with Ben and the org-wide one, and lists exactly those.
  Ben is refused payroll even though it is org-wide (the deny beats the tier).
- Dee owns the projects, private, walled-off or not, and manages all of them as their steward.
- A guest gets nothing.

## Quick start: database/sql

Create the store on your `*sql.DB` and let it create its tables (or run `store.Schema()` in your
own migrations). Then build a gate on it and register each record type:

```go
store, err := sqlstore.New(sqlstore.On(db), sqlstore.Config{Dialect: sqlstore.SQLite, TeamColumn: "org_id"})
check(err)
check(store.CreateSchema(ctx))
```

```go
gate := cascade.NewGate(store, cascade.UseGrants(store))
check(gate.Register(cascade.Type("project"), cascade.TypeOptions{Listing: &projectColumns}))
```

Use `sqlstore.Postgres` for PostgreSQL. `TeamColumn` names the team column in the store's tables
(`team_id` when empty).

Check one record with `gate.Check(ctx, principal, cascade.Update, project)`. The result's
`Allowed()` says yes or no, and `HidesExistence()` says whether to answer "not found" rather than
"forbidden".

For an index page, tell the gate where each column lives when you register the type:

```go
var projectColumns = cascade.ListingColumns{
	Table: "projects", Key: "id", Team: "org_id", Tier: "tier",
	Owner: cascade.OwnerColumns{ID: "owner_id", Is: "user"},
}
```

Then ask for the listing and render it as a condition on your own query:

```go
ctx := cascade.WithTeam(ctx, org)
listing, err := gate.Listing(ctx, principal, cascade.Type("project"))
check(err)
cond, args, err := store.Condition(listing, 0)
check(err)
rows, err := db.QueryContext(ctx, `SELECT name FROM projects WHERE `+cond+` ORDER BY id`, args...)
```

`Condition`'s second argument is the number of placeholders that come before the condition in
your query, so PostgreSQL's `$n` numbering continues from there. Columns are qualified with the
table's name, so do not alias the table.

## Quick start: Laravel for Go

Create the binding, register your types on its gate, and add it to the application's packages. Its
migrations create the same tables as `sqlstore`:

```go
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
```

Your models implement the record interfaces, as `Project` does in the example. Then, in a route,
authorize one record or scope a query to the rows the user may list:

```go
if err := auth.Authorize(r, cascadelaravel.Update[User](doc)); err != nil {
	return web.Fail(err)
}
```

```go
scope, err := cascadelaravel.Listed[Document](r, auth.User[User](r), cascade.Type("document"))
if err != nil {
	return web.Fail(err)
}
docs, err := model.Query[Document]().Scope(scope).OrderBy("title").Get(r)
```

The `cascadelaravel.Team` middleware puts the request's team on the context from a function you
supply. To manage roles and grants, take the store for the current connection, which keeps you
inside a running transaction:

```go
store, err := cascadelaravel.From(ctx).Store(ctx)
if err != nil {
	return err
}
if err := store.CreatePermission(ctx, "document.update"); err != nil {
	return err
}
```

The full program is [`laravel/quickstart_test.go`](laravel/quickstart_test.go), which `go test`
runs.

## Guarantees

Each guarantee is tested in Go. Most are ported from a test of the PHP package, named here; the
rest are new to the port.

| Guarantee | Go tests | PHP test |
|---|---|---|
| Permission names are derived the same way | `name_test.go` | `PermissionNamerTest.php` |
| The class, instance and own rungs, and refusal when none holds | `cascade_test.go` | `CascadeResolutionTest.php` |
| Per-ability overrides; a non-standard override is refused | `gate_test.go` | `CascadePolicyRegistrarTest.php` |
| Custom abilities fall through to their definition | `gate_test.go` | `CustomAbilityFallthroughTest.php` |
| Rights count only in their team; the team column is configurable | `cascade_test.go` | `TeamScopingTest.php` |
| A type-and-id owner matches on both | `cascade_test.go`, `share_test.go`, `listing_test.go` | `MorphOwnerTest.php` |
| An owner list counts each of its owners | `cascade_test.go` | `CascadeResolutionTest.php`, `HasUserTest.php` |
| Steward, grants nearest-wins, and tiers | `share_test.go`, `reach_test.go` | `VisibilityResolutionTest.php` |
| A record with no owner takes its container's steward | `share_test.go` | `StewardClimbTest.php` |
| A guest reaches tiers only; custom resolvers | `reach_test.go`, `listing_test.go` | `ReachAndAnonymousTest.php` |
| Listings by class, own and no permission | `listing_test.go` | `ScopeForUserTest.php` |
| Listings by tier, grant, deny and listed flag | `listing_test.go` | `VisibilityScopeForUserTest.php` |
| With no grant source, grants are inert and the steward resolves | `share_test.go` | `GrantModelSeamTest.php` |
| An unsaved record is answered from class permissions only | `cascade_test.go`, `reach_test.go` | `UnsavedModelPolicyTest.php` |
| A record's own team decides over the request's team | `TestARecordsTeamDecidesWithTheStore` | new |
| The tenant tier opens only to the record's own team | `TestTenantTierOpensToTheRecordsTeamOnly` | new |
| A failing store, resolver or container is an error, never a refusal | `TestBrokenConnectionIsAnError`, `TestAResolverErrorIsAnError`, `TestAFailingGrantSourceOrContainerIsAnError`, `TestListingErrors` | new |
| A listing never lists a row that its check would refuse | `TestListingAgreesWithThePerRecordView` | new |
| The Laravel migrations create exactly the store's schema | `TestMigrationsMatchTheStoreSchema` | new |

Tests that touch the database run on SQLite in memory, and also on PostgreSQL when
`CASCADE_TEST_POSTGRES_DSN` (and, for the Laravel binding, `CASCADE_TEST_LARAVEL_POSTGRES_URL`)
names a database the tests may create tables in.

## Deliberate differences from laravel-permission-cascade

Each of these is a choice, not a regression. The package documentation (`doc.go`) keeps the same
list.

- A record's own team wins over the request's team. The PHP package reads one global team id;
  here a right held in one team never applies to another team's record.
- A type's permission segment is whatever `CascadeType` returns. PHP derives it from the model's
  morph alias and warns once about an un-aliased class name; Go has no class names to warn about.
- Name parts are slugged to ASCII letters and digits only: every run of other characters,
  including underscores and non-ASCII letters, becomes `-`. PHP transliterates non-ASCII letters
  first. Empty parts are dropped, never joined as `..`. PHP also drops a falsy part such as `0`;
  Go keeps it, so a record whose key is `0` names `document.0.update`.
- Registering a policy override for an ability outside the seven standard abilities is an error at
  registration, as in PHP. Registering the same type twice, or defining the same ability name
  twice, is also an error, where Laravel silently replaces the first.
- Owners are read through `CascadeOwners`, which takes the check's context and may fail. A failure
  to read owners fails the check with an error, where PHP's relation query throws. One interface
  covers PHP's three owner shapes (an owner column, a type-and-id pair, an owner list). An owner
  matches only when both its type and its id match the principal's.
- Inherent stewardship is one per-type option and governs both the per-record check and the
  listing, so an owner's own rows list exactly when their own page opens. Its default,
  `StewardshipAuto`, turns it on for a type whose records are `Visible`. A type that is not, but
  whose owners should steward it, is registered with `StewardshipOn`.
- The grant source is one per gate, wired with `UseGrants`, where PHP configures one grant model.
  With none wired, grants are inert and the steward still resolves.
- Containers are read through `CascadeContainers`, nearest first, with the check's context; a
  failure fails the check with an error. Owners and containers are read at most once per check.
- The reach resolver receives the record, so a tier can depend on the record's team. The tenant
  tier opens a record to members of that record's own team (a role assigned in that team, not one
  held in no team), and to every signed-in principal when the record has no team, which is the PHP
  meaning. The resolver is asked for view or manage, as in PHP, and may be chosen per type.
- A listing reads a record's own tier and its direct grants only. Tiers and grants inherited from
  a container are honoured by the per-record check, not by the listing, so a row shared through
  its folder opens but is not listed, and a row denied through its folder can be listed and then
  refused.
- Grants apply to records that are not `Visible`, in the per-record check and in the listing. This
  is broader than PHP, which reads grants only for a model with visibility.
- A listing in a team lists the rows of that team and the rows of no team. The rows of another
  team, whose roles and grants could refuse them, are left out even when `{type}.view` is held.
  Outside a team, only the rows of no team are listed by tier or grant. An inherent steward's own
  rows list in every team, as their pages open in every team.
- A listed column holding NULL counts as listed; PHP lists only rows where it is true.
- `{type}.view` adds every row to the listing, alongside the principal's own and shared rows, where
  PHP returns early; the result is the same when the class permission covers every row.

## Not in version 1

- Credential (token) scopes, which narrow what an API token may do.
- The entitlement resolver, which gates abilities on what a plan includes.
- Visibility records kept off the record's table.
- Hooks that stamp the owner on a record when it is created.
- A marker for permissions that only an explicit seeder may give to a role (PHP's
  `GrantedExplicitly`).
- A MySQL schema. The store speaks SQLite and PostgreSQL.

## License

MIT
