package cascade_test

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"testing"

	cascade "github.com/stephenr85/go-permission-cascade"
	"github.com/stephenr85/go-permission-cascade/internal/testdb"
	"github.com/stephenr85/go-permission-cascade/sqlstore"
)

// The listing tables. Keys and owner ids are text, as the store keeps principal ids.
var listingTables = []string{
	`CREATE TABLE widgets (id VARCHAR(255) PRIMARY KEY, user_id VARCHAR(255), team_id VARCHAR(255))`,
	`CREATE TABLE vaults (id VARCHAR(255) PRIMARY KEY, user_id VARCHAR(255), visibility VARCHAR(255), listed BOOLEAN, team_id VARCHAR(255))`,
	`CREATE TABLE posts (id VARCHAR(255) PRIMARY KEY, user_id VARCHAR(255), visibility VARCHAR(255), listed BOOLEAN)`,
	`CREATE TABLE seals (id VARCHAR(255) PRIMARY KEY, user_type VARCHAR(255), user_id VARCHAR(255), visibility VARCHAR(255))`,
	`CREATE TABLE tokens (id VARCHAR(255) PRIMARY KEY, user_type VARCHAR(255), user_id VARCHAR(255))`,
	`CREATE TABLE items (id VARCHAR(255) PRIMARY KEY, vault_id VARCHAR(255), visibility VARCHAR(255))`,
	`CREATE TABLE gadgets (id VARCHAR(255) PRIMARY KEY)`,
}

var (
	widgetCols = cascade.ListingColumns{Table: "widgets", Team: "team_id", Owner: cascade.OwnerColumns{ID: "user_id", Is: "user"}}
	vaultCols  = cascade.ListingColumns{Table: "vaults", Team: "team_id", Owner: cascade.OwnerColumns{ID: "user_id", Is: "user"},
		Tier: "visibility", Listed: "listed"}
	postCols   = cascade.ListingColumns{Table: "posts", Owner: cascade.OwnerColumns{ID: "user_id", Is: "user"}, Tier: "visibility", Listed: "listed"}
	sealCols   = cascade.ListingColumns{Table: "seals", Owner: cascade.OwnerColumns{ID: "user_id", Type: "user_type"}, Tier: "visibility"}
	tokenCols  = cascade.ListingColumns{Table: "tokens", Owner: cascade.OwnerColumns{ID: "user_id", Type: "user_type"}}
	itemCols   = cascade.ListingColumns{Table: "items", Tier: "visibility"}
	gadgetCols = cascade.ListingColumns{Table: "gadgets", Owner: cascade.OwnerColumns{ID: "user_id", Type: "user_type",
		Through: &cascade.OwnerTable{Name: "userables", Record: "userable_id", RecordType: "userable_type"}}}
)

// post is a record with a tier and a listed flag (the PHP Post); the per-record check ignores the
// flag.
type post struct{ id, owner, tier string }

func (p post) CascadeType() string { return "post" }
func (p post) CascadeKey() string  { return p.id }
func (p post) Persisted() bool     { return true }
func (p post) CascadeTier() string { return p.tier }
func (p post) CascadeOwners(context.Context) ([]cascade.Ref, error) {
	return []cascade.Ref{{Type: "user", ID: p.owner}}, nil
}

// listEnv is a store with the listing tables, and a gate wired to it for grants with every listed
// type registered.
type listEnv struct {
	*env
	b testdb.Backend
}

func newListEnv(t *testing.T, b testdb.Backend, postReach cascade.ReachResolver, options ...cascade.GateOption) listEnv {
	t.Helper()
	e := listEnv{env: newEnv(t, b, sqlstore.Config{}), b: b}
	for _, stmt := range listingTables {
		if _, err := e.db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	e.gate = cascade.NewGate(e.store, append([]cascade.GateOption{cascade.UseGrants(e.store)}, options...)...)
	for typ, opts := range map[string]cascade.TypeOptions{
		"widget": {Listing: &widgetCols},
		"vault":  {Listing: &vaultCols},
		"post":   {Listing: &postCols, Reach: postReach},
		"seal":   {Listing: &sealCols},
		"token":  {Listing: &tokenCols, Stewardship: cascade.StewardshipOn},
		"item":   {Listing: &itemCols},
		"gadget": {Listing: &gadgetCols},
	} {
		must(t, e.gate.Register(cascade.Type(typ), opts))
	}
	return e
}

// insert runs q, written with ? placeholders, with args.
func (e listEnv) insert(t *testing.T, q string, args ...any) {
	t.Helper()
	if e.b.Dialect == sqlstore.Postgres {
		for n := 1; strings.Contains(q, "?"); n++ {
			q = strings.Replace(q, "?", "$"+strconv.Itoa(n), 1)
		}
	}
	if _, err := e.db.Exec(q, args...); err != nil {
		t.Fatal(err)
	}
}

func null(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// vault inserts a vault row and returns its record.
func (e listEnv) vault(t *testing.T, id, owner, tier string, listed any, team string) *vault {
	t.Helper()
	e.insert(t, `INSERT INTO vaults (id, user_id, visibility, listed, team_id) VALUES (?, ?, ?, ?, ?)`, id, null(owner), null(tier), listed, null(team))
	return &vault{id: id, owner: owner, tier: tier, team: team}
}

func (e listEnv) post(t *testing.T, id, owner, tier string, listed any) post {
	t.Helper()
	e.insert(t, `INSERT INTO posts (id, user_id, visibility, listed) VALUES (?, ?, ?, ?)`, id, owner, tier, listed)
	return post{id: id, owner: owner, tier: tier}
}

func in(team string) context.Context {
	if team == "" {
		return context.Background()
	}
	return cascade.WithTeam(context.Background(), team)
}

// list asks the gate for p's listing of typ in team, renders it, and runs it.
func (e listEnv) list(t *testing.T, team string, p *cascade.Ref, typ string) []string {
	t.Helper()
	ids, err := e.listing(in(team), p, typ, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	return ids
}

// listing runs the listing inside a host query with an extra filter (and its arguments) ahead of
// the rendered condition.
func (e listEnv) listing(ctx context.Context, p *cascade.Ref, typ, filter string, filterArgs []any) ([]string, error) {
	l, err := e.gate.Listing(ctx, p, cascade.Type(typ))
	if err != nil {
		return nil, err
	}
	cond, args, err := e.store.Condition(l, len(filterArgs))
	if err != nil {
		return nil, err
	}
	cols := l.Columns
	q := "SELECT " + cols.Table + "." + cols.Key + " FROM " + cols.Table + " WHERE " + filter + cond + " ORDER BY " + cols.Table + "." + cols.Key
	rows, err := e.db.QueryContext(ctx, q, append(filterArgs, args...)...)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", q, err)
	}
	defer rows.Close()
	ids := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func (e listEnv) member(t *testing.T, p *cascade.Ref, team string) {
	t.Helper()
	ctx := context.Background()
	if err := e.store.CreateRole(ctx, team, "member"); err != nil {
		t.Fatal(err)
	}
	must(t, e.store.AssignRole(ctx, *p, team, "member"))
}

func (e listEnv) grantOn(t *testing.T, rec cascade.Record, to *cascade.Ref, ability cascade.GrantAbility, effect cascade.Effect) {
	t.Helper()
	must(t, e.store.Grant(context.Background(), ref(rec), *to, ability, effect))
}

func wantIDs(t *testing.T, got []string, want ...string) {
	t.Helper()
	if want == nil {
		want = []string{}
	}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("listed %v, want %v", got, want)
	}
}

// --- Ports ScopeForUserTest.php.

func widgets(t *testing.T, e listEnv) {
	t.Helper()
	e.insert(t, `INSERT INTO widgets (id, user_id, team_id) VALUES ('mine', ?, ?), ('theirs', ?, ?)`, owner.ID, team1, other.ID, team1)
}

// "returns all records with an unqualified view permission"
func TestListingWithTheClassPermissionListsAll(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newListEnv(t, b, nil)
		widgets(t, e)
		e.grant(t, owner, team1, "widget.view")
		wantIDs(t, e.list(t, team1, owner, "widget"), "mine", "theirs")
	})
}

// "scopes to owned records with an own.view permission"
func TestListingWithOwnViewListsOwned(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newListEnv(t, b, nil)
		widgets(t, e)
		e.grant(t, owner, team1, "widget.own.view")
		wantIDs(t, e.list(t, team1, owner, "widget"), "mine")
	})
}

// "returns nothing without any view permission"
func TestListingWithNoPermissionListsNothing(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newListEnv(t, b, nil)
		widgets(t, e)
		wantIDs(t, e.list(t, team1, owner, "widget"))
	})
}

// {type}.view held in team A lists team A's rows and not team B's.
func TestListingClassPermissionStaysInItsTeam(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newListEnv(t, b, nil)
		e.insert(t, `INSERT INTO widgets (id, user_id, team_id) VALUES ('a1', ?, 'A'), ('a2', ?, 'A'), ('b1', ?, 'B')`, other.ID, other.ID, other.ID)
		e.grant(t, owner, "A", "widget.view")
		wantIDs(t, e.list(t, "A", owner, "widget"), "a1", "a2")
		wantIDs(t, e.list(t, "B", owner, "widget"))
		e.grant(t, owner, "B", "widget.own.view")
		e.insert(t, `INSERT INTO widgets (id, user_id, team_id) VALUES ('mineB', ?, 'B'), ('mineA', ?, 'A')`, owner.ID, owner.ID)
		wantIDs(t, e.list(t, "B", owner, "widget"), "mineB")
	})
}

// --- Ports VisibilityScopeForUserTest.php. The actor is a member of team 1 with no permission.

// "includes the tier-visible set for a member with zero tokens"
func TestListingIncludesTheTierSet(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newListEnv(t, b, nil)
		e.member(t, actor, team1)
		e.vault(t, "priv", owner.ID, cascade.TierPrivate, nil, team1)
		e.vault(t, "tenant", owner.ID, cascade.TierTenant, nil, team1)
		e.vault(t, "platform", owner.ID, cascade.TierPlatform, nil, team1)
		wantIDs(t, e.list(t, team1, actor, "vault"), "tenant", "platform")
	})
}

// "includes own records when the user holds own.view, on top of the tier set"
func TestListingIncludesOwnRowsOnTopOfTheTierSet(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newListEnv(t, b, nil)
		e.member(t, actor, team1)
		e.grant(t, actor, team1, "vault.own.view")
		e.vault(t, "mine", actor.ID, cascade.TierPrivate, nil, team1)
		e.vault(t, "theirs", owner.ID, cascade.TierPrivate, nil, team1)
		e.vault(t, "platform", owner.ID, cascade.TierPlatform, nil, team1)
		wantIDs(t, e.list(t, team1, actor, "vault"), "mine", "platform")
	})
}

// "includes records shared by a direct allow grant"
func TestListingIncludesADirectAllow(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newListEnv(t, b, nil)
		e.member(t, actor, team1)
		shared := e.vault(t, "shared", owner.ID, cascade.TierPrivate, nil, team1)
		managed := e.vault(t, "managed", owner.ID, cascade.TierPrivate, false, team1)
		e.vault(t, "other", owner.ID, cascade.TierPrivate, nil, team1)
		e.grantOn(t, shared, actor, viewG, allowE)
		e.grantOn(t, managed, actor, manage, allowE)
		wantIDs(t, e.list(t, team1, actor, "vault"), "shared", "managed")
	})
}

// "subtracts a deny grant from the shared set but never from own"
func TestListingDenySubtractsFromSharedNeverFromOwn(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newListEnv(t, b, nil)
		e.member(t, actor, team1)
		e.grant(t, actor, team1, "vault.own.view")
		mine := e.vault(t, "mine", actor.ID, cascade.TierTenant, nil, team1)
		denied := e.vault(t, "denied", owner.ID, cascade.TierTenant, nil, team1)
		granted := e.vault(t, "granted", owner.ID, cascade.TierPrivate, nil, team1)
		manageDenied := e.vault(t, "manage-denied", owner.ID, cascade.TierTenant, nil, team1)
		e.grantOn(t, mine, actor, viewG, denyE)
		e.grantOn(t, denied, actor, viewG, denyE)
		e.grantOn(t, granted, actor, viewG, allowE)
		e.grantOn(t, granted, actor, viewG, denyE)
		// A manage deny does not refuse view, so it leaves the row listed.
		e.grantOn(t, manageDenied, actor, manage, denyE)
		wantIDs(t, e.list(t, team1, actor, "vault"), "mine", "manage-denied")
	})
}

// "returns nothing for a private corpus the user neither owns nor is granted"
func TestListingAPrivateCorpusListsNothing(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newListEnv(t, b, nil)
		e.member(t, actor, team1)
		e.vault(t, "a", owner.ID, cascade.TierPrivate, nil, team1)
		e.vault(t, "b", owner.ID, cascade.TierPrivate, nil, team1)
		wantIDs(t, e.list(t, team1, actor, "vault"))
	})
}

// A tenant row lists to members of its team only, and only in a listing of that team.
func TestListingTenantRowsStayInTheTeam(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newListEnv(t, b, nil)
		e.member(t, actor, "A")
		e.vault(t, "a", owner.ID, cascade.TierTenant, nil, "A")
		e.vault(t, "b", owner.ID, cascade.TierTenant, nil, "B")
		e.vault(t, "none", owner.ID, cascade.TierTenant, nil, "")
		wantIDs(t, e.list(t, "A", actor, "vault"), "a", "none")
		wantIDs(t, e.list(t, "B", actor, "vault"))
		wantIDs(t, e.list(t, "", actor, "vault"), "none")
	})
}

// An inherent steward's own rows list in every team, as their pages open in every team.
func TestListingAStewardListsTheirRowsInEveryTeam(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newListEnv(t, b, nil)
		rows := []*vault{
			e.vault(t, "a", actor.ID, cascade.TierPrivate, false, "A"),
			e.vault(t, "b", actor.ID, cascade.TierPrivate, false, "B"),
			e.vault(t, "none", actor.ID, cascade.TierPrivate, false, ""),
		}
		e.vault(t, "theirs", owner.ID, cascade.TierPrivate, nil, "A")
		wantIDs(t, e.list(t, "A", actor, "vault"), "a", "b", "none")
		for _, v := range rows {
			if !e.allowsIn(t, "A", actor, cascade.View, v) {
				t.Errorf("%s should open to its steward", v.id)
			}
		}
	})
}

// A guest holds no role or grant another team could use to refuse a row, so the tier rows a guest
// may list are listed from every team.
func TestListingAGuestListsTierRowsOfEveryTeam(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		guests := &openResolver{open: []string{cascade.TierPlatform}, listed: []string{cascade.TierPlatform}}
		e := newListEnv(t, b, nil, cascade.UseReach(guests))
		rows := []*vault{
			e.vault(t, "a", owner.ID, cascade.TierPlatform, nil, "A"),
			e.vault(t, "b", owner.ID, cascade.TierPlatform, true, "B"),
			e.vault(t, "none", owner.ID, cascade.TierPlatform, nil, ""),
		}
		e.vault(t, "hidden", owner.ID, cascade.TierPlatform, false, "A")
		wantIDs(t, e.list(t, "A", nil, "vault"), "a", "b", "none")
		for _, v := range rows {
			if !e.allowsIn(t, "A", nil, cascade.View, v) {
				t.Errorf("%s should open to a guest", v.id)
			}
		}
	})
}

// --- Ports the listing cases of ReachAndAnonymousTest.php.

// "grants an anonymous viewer nothing under the default reach vocabulary"
func TestListingDefaultResolverListsAGuestNothing(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newListEnv(t, b, nil)
		e.vault(t, "t", owner.ID, cascade.TierTenant, nil, "")
		e.vault(t, "p", owner.ID, cascade.TierPlatform, nil, "")
		wantIDs(t, e.list(t, team1, nil, "vault"))
	})
}

// "lists only public+listed rows to an anonymous viewer"
func TestListingAGuestListsOnlyPublicListedRows(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newListEnv(t, b, publicResolver())
		e.post(t, "listed", owner.ID, "public", true)
		e.post(t, "null-listed", owner.ID, "public", nil)
		e.post(t, "hidden", owner.ID, "public", false)
		e.post(t, "unlisted", owner.ID, "unlisted", false)
		e.post(t, "private", owner.ID, "private", nil)
		wantIDs(t, e.list(t, team1, nil, "post"), "listed", "null-listed")
	})
}

// "lets an anonymous viewer reach an UNLISTED record directly (public-but-unlisted)"
func TestListingAnUnlistedRowOpensButDoesNotList(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newListEnv(t, b, publicResolver())
		unlisted := e.post(t, "u", owner.ID, "unlisted", false)
		if !e.allowsIn(t, team1, nil, cascade.View, unlisted) {
			t.Error("a guest should open the unlisted row")
		}
		wantIDs(t, e.list(t, team1, nil, "post"))
	})
}

// "keeps the discoverability axis orthogonal: a public+unlisted row is viewable but out of the feed"
func TestListingTheListedFlagIsOrthogonalToReach(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newListEnv(t, b, publicResolver())
		shown := e.post(t, "shown", owner.ID, "public", true)
		hidden := e.post(t, "hidden", owner.ID, "public", false)
		for _, p := range []post{shown, hidden} {
			if !e.allowsIn(t, team1, actor, cascade.View, p) {
				t.Errorf("%s should open", p.id)
			}
		}
		wantIDs(t, e.list(t, team1, actor, "post"), "shown")
	})
}

// "lists the owner's own unlisted rows regardless of the listed filter"
func TestListingAnOwnersUnlistedRowsList(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newListEnv(t, b, publicResolver())
		e.grant(t, owner, team1, "post.own.view")
		e.post(t, "mine", owner.ID, "unlisted", false)
		e.post(t, "theirs", actor.ID, "unlisted", false)
		wantIDs(t, e.list(t, team1, owner, "post"), "mine")
	})
}

// "still lets a member see a public row in their feed with zero tokens"
func TestListingAZeroPermissionMemberListsAPublicRow(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newListEnv(t, b, publicResolver())
		e.post(t, "pub", owner.ID, "public", true)
		wantIDs(t, e.list(t, team1, actor, "post"), "pub")
	})
}

// --- Ports the listing cases of MorphOwnerTest.php.

func seals(t *testing.T, e listEnv) {
	t.Helper()
	e.insert(t, `INSERT INTO seals (id, user_type, user_id, visibility) VALUES ('mine', 'user', ?, 'private'), ('theirs', 'user', ?, 'private'), ('team', 'team', ?, 'private')`,
		owner.ID, actor.ID, owner.ID)
}

func tokens(t *testing.T, e listEnv) {
	t.Helper()
	e.insert(t, `INSERT INTO tokens (id, user_type, user_id) VALUES ('mine', 'user', ?), ('theirs', 'user', ?), ('team', 'team', ?)`,
		owner.ID, actor.ID, owner.ID)
}

// "scopes to morph-owned rows through the directory-ACL own branch with own.view" and "... with
// ZERO tokens (inherent owner)". A principal of another type with the same id owns nothing.
func TestListingAMorphOwnedVisibleType(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newListEnv(t, b, nil)
		seals(t, e)
		wantIDs(t, e.list(t, team1, owner, "seal"), "mine")
		e.grant(t, owner, team1, "seal.own.view")
		wantIDs(t, e.list(t, team1, owner, "seal"), "mine")
	})
}

// "scopes to morph-owned rows through the legacy path with own.view" and "... with ZERO tokens
// (inherent owner)": a type with no tier, registered with StewardshipOn.
func TestListingAMorphOwnedSteward(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newListEnv(t, b, nil)
		tokens(t, e)
		wantIDs(t, e.list(t, team1, owner, "token"), "mine")
		e.grant(t, owner, team1, "token.own.view")
		wantIDs(t, e.list(t, team1, owner, "token"), "mine")
		wantIDs(t, e.list(t, team1, actor, "token"), "theirs")
	})
}

// An owner list in a join table, as for the gadget's userables.
func TestListingOwnersThroughAJoinTable(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newListEnv(t, b, nil)
		e.insert(t, `INSERT INTO gadgets (id) VALUES ('mine'), ('theirs'), ('shared'), ('other-type')`)
		e.gadget(t, "mine", owner)
		e.gadget(t, "theirs", other)
		e.gadget(t, "shared", other, owner)
		e.insert(t, `INSERT INTO userables (user_type, user_id, userable_type, userable_id) VALUES ('user', ?, 'widget', 'other-type')`, owner.ID)
		wantIDs(t, e.list(t, team1, owner, "gadget"))
		e.grant(t, owner, team1, "gadget.own.view")
		wantIDs(t, e.list(t, team1, owner, "gadget"), "mine", "shared")
	})
}

// --- Containers.

// A record shared only through its container opens, and is not listed: the listing reads a
// record's own tier and direct grants only.
func TestListingARowSharedThroughItsContainerOpensButDoesNotList(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newListEnv(t, b, nil)
		folder := e.vault(t, "folder", owner.ID, cascade.TierPrivate, nil, "")
		e.insert(t, `INSERT INTO items (id, vault_id, visibility) VALUES ('in', 'folder', NULL)`)
		e.grantOn(t, folder, actor, viewG, allowE)
		it := item{id: "in", in: folder}
		if !e.allowsIn(t, team1, actor, cascade.View, it) {
			t.Fatal("the item should open through its folder's grant")
		}
		wantIDs(t, e.list(t, team1, actor, "item"))
		wantIDs(t, e.list(t, team1, actor, "vault"), "folder")
	})
}

// --- Agreement with the per-record view.

// Over a generated mix of owners, tiers, listed flags, teams, permissions, memberships and direct
// grants to principals and roles, no row a listing returns is refused by the per-record view in
// the same context.
func TestListingAgreesWithThePerRecordView(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		seeds := 6
		if b.Dialect == sqlstore.Postgres {
			seeds = 3
		}
		for seed := range seeds {
			t.Run(strconv.Itoa(seed), func(t *testing.T) { agreement(t, b, uint64(seed)) })
		}
	})
}

func agreement(t *testing.T, b testdb.Backend, seed uint64) {
	e := newListEnv(t, b, nil)
	r := rand.New(rand.NewPCG(seed, 7))
	ctx := context.Background()
	pick := func(s []string) string { return s[r.IntN(len(s))] }

	users := []*cascade.Ref{user("1"), user("2"), user("3"), user("4")}
	teams := []string{"", "A", "B"}
	for _, team := range teams {
		must(t, e.store.CreateRole(ctx, team, "member"))
	}
	for _, u := range users {
		for _, team := range teams {
			if r.IntN(2) == 0 {
				must(t, e.store.AssignRole(ctx, *u, team, "member"))
			}
			for _, name := range []string{"vault.view", "vault.own.view", cascade.DefaultPlatformManage} {
				if r.IntN(6) == 0 {
					e.grant(t, u, team, name)
				}
			}
		}
	}

	var rows []*vault
	hidden := map[string]bool{}
	for i := range 30 {
		owner := ""
		if r.IntN(4) > 0 {
			owner = users[r.IntN(len(users))].ID
		}
		var listed any
		switch r.IntN(3) {
		case 1:
			listed = true
		case 2:
			listed = false
		}
		tier := pick([]string{"", cascade.TierPrivate, cascade.TierTenant, cascade.TierPlatform, "custom"})
		rows = append(rows, e.vault(t, "v"+strconv.Itoa(i), owner, tier, listed, pick(teams)))
		hidden[rows[i].id] = listed == false
	}
	for range 40 {
		on := rows[r.IntN(len(rows))]
		ability := []cascade.GrantAbility{viewG, manage}[r.IntN(2)]
		effect := []cascade.Effect{allowE, denyE}[r.IntN(2)]
		if r.IntN(3) == 0 {
			must(t, e.store.GrantRole(ctx, ref(on), pick(teams), "member", ability, effect))
		} else {
			e.grantOn(t, on, users[r.IntN(len(users))], ability, effect)
		}
	}

	byID := map[string]*vault{}
	for _, v := range rows {
		byID[v.id] = v
	}
	listed := 0
	for _, p := range append(users, nil) {
		for _, team := range teams {
			ids := e.list(t, team, p, "vault")
			listed += len(ids)
			l, err := e.gate.Listing(in(team), p, cascade.Type("vault"))
			must(t, err)
			if want := evaluate(l, rows, hidden); !slices.Equal(ids, want) {
				t.Errorf("seed %d: %v in team %q: the condition selects %v, the listing %v (%+v)", seed, p, team, ids, want, l)
			}
			for _, id := range ids {
				if !e.allowsIn(t, team, p, cascade.View, byID[id]) {
					t.Errorf("seed %d: %v lists %s (%+v) in team %q, but its view refuses it", seed, p, id, *byID[id], team)
				}
			}
		}
	}
	if listed == 0 {
		t.Errorf("seed %d: nothing listed; the mix is too thin to test", seed)
	}
}

// evaluate selects rows by the listing value itself, as the rendered condition should.
func evaluate(l cascade.Listing, rows []*vault, hidden map[string]bool) []string {
	inScope := func(s cascade.TeamScope, team string) bool {
		switch s {
		case cascade.InTeam:
			return team == "" || l.HasTeam && team == l.Team
		case cascade.NoTeam:
			return team == ""
		}
		return true
	}
	ids := []string{}
	for _, v := range rows {
		all := l.All && inScope(l.AllScope, v.team)
		own := l.Owner != nil && v.owner != "" && *l.Owner == cascade.Ref{Type: "user", ID: v.owner} && inScope(l.OwnerScope, v.team)
		shared := (slices.Contains(l.Tiers, v.tier) && !hidden[v.id] || slices.Contains(l.Allow, v.id)) &&
			inScope(l.SharedScope, v.team) && !slices.Contains(l.Deny, v.id)
		if l.Everything() || all || own || shared {
			ids = append(ids, v.id)
		}
	}
	slices.Sort(ids)
	return ids
}

// --- The rendered condition in a host's query.

// The condition sits inside a host's own SELECT after its own filter and arguments.
func TestListingConditionComposesWithAHostsFilter(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newListEnv(t, b, nil)
		e.member(t, actor, team1)
		e.vault(t, "a", owner.ID, cascade.TierTenant, nil, team1)
		e.vault(t, "b", owner.ID, cascade.TierPlatform, nil, team1)
		e.vault(t, "mine", actor.ID, cascade.TierPrivate, nil, team1)
		e.vault(t, "c", owner.ID, cascade.TierPrivate, nil, team1)
		filter := "vaults.id <> ? AND "
		if b.Dialect == sqlstore.Postgres {
			filter = "vaults.id <> $1 AND "
		}
		ids, err := e.listing(in(team1), actor, "vault", filter, []any{"a"})
		if err != nil {
			t.Fatal(err)
		}
		wantIDs(t, ids, "b", "mine")
	})
}

// A type whose override answers view lists everything or nothing.
func TestListingFollowsAViewOverride(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newListEnv(t, b, nil)
		widgets(t, e)
		for _, open := range []bool{true, false} {
			e.gate = cascade.NewGate(e.store, cascade.UseGrants(e.store))
			must(t, e.gate.Register(cascade.Type("widget"), cascade.TypeOptions{Listing: &widgetCols, Overrides: map[cascade.Ability]bool{cascade.View: open}}))
			got := e.list(t, team1, actor, "widget")
			if open {
				wantIDs(t, got, "mine", "theirs")
			} else {
				wantIDs(t, got)
			}
		}
	})
}

// countingGrants counts the store's grant queries.
type countingGrants struct {
	*sqlstore.Store
	byChain, byType int
}

func (c *countingGrants) GrantsFor(ctx context.Context, p cascade.Ref, team string, hasTeam bool, chain []cascade.Ref) ([]cascade.Grant, error) {
	c.byChain++
	return c.Store.GrantsFor(ctx, p, team, hasTeam, chain)
}

func (c *countingGrants) GrantsOnType(ctx context.Context, p cascade.Ref, team string, hasTeam bool, typ string) ([]cascade.Grant, error) {
	c.byType++
	return c.Store.GrantsOnType(ctx, p, team, hasTeam, typ)
}

// A listing makes one grant query, however many rows and grants there are.
func TestListingMakesOneGrantQuery(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newListEnv(t, b, nil)
		counter := &countingGrants{Store: e.store}
		e.gate = cascade.NewGate(e.store, cascade.UseGrants(counter))
		must(t, e.gate.Register(cascade.Type("vault"), cascade.TypeOptions{Listing: &vaultCols}))
		for i := range 5 {
			v := e.vault(t, "v"+strconv.Itoa(i), owner.ID, cascade.TierPrivate, nil, team1)
			e.grantOn(t, v, actor, viewG, allowE)
		}
		wantIDs(t, e.list(t, team1, actor, "vault"), "v0", "v1", "v2", "v3", "v4")
		if counter.byType != 1 || counter.byChain != 0 {
			t.Errorf("grant queries: %d by type, %d by chain; want 1 and 0", counter.byType, counter.byChain)
		}
		// Every row, which {type}.view held outside a team lists, needs no grants.
		e.grant(t, owner, "", "vault.view")
		wantIDs(t, e.list(t, "", owner, "vault"), "v0", "v1", "v2", "v3", "v4")
		if counter.byType != 1 {
			t.Errorf("a listing of every row read grants: %d queries", counter.byType)
		}
	})
}

// chainOnly is a grant source that cannot list grants by type.
type chainOnly struct{ cascade.GrantSource }

var errStore = errors.New("store down")

// failingStore fails every grant query and permission check.
type failingStore struct{}

func (failingStore) GrantsFor(context.Context, cascade.Ref, string, bool, []cascade.Ref) ([]cascade.Grant, error) {
	return nil, errStore
}
func (failingStore) GrantsOnType(context.Context, cascade.Ref, string, bool, string) ([]cascade.Grant, error) {
	return nil, errStore
}
func (failingStore) Permits(context.Context, cascade.Ref, string, bool, string) (bool, error) {
	return false, errStore
}

type failingTiers struct{ openResolver }

func (failingTiers) ListableTiers(context.Context, *cascade.Ref) ([]string, error) {
	return nil, errStore
}

// A listing fails, never narrows, when what it reads fails or cannot be read.
func TestListingErrors(t *testing.T) {
	ctx := context.Background()
	gate := func(permits cascade.Permits, opts cascade.TypeOptions, options ...cascade.GateOption) *cascade.Gate {
		g := cascade.NewGate(permits, options...)
		must(t, g.Register(cascade.Type("vault"), opts))
		return g
	}
	none := cascade.PermitsFunc(func(context.Context, cascade.Ref, string, bool, string) (bool, error) { return false, nil })
	cases := map[string]struct {
		g    *cascade.Gate
		p    *cascade.Ref
		want error
	}{
		"not registered":       {g: cascade.NewGate(none), p: actor, want: cascade.ErrNoListing},
		"no listing columns":   {g: gate(none, cascade.TypeOptions{}), p: actor, want: cascade.ErrNoListing},
		"grants not by type":   {g: gate(none, cascade.TypeOptions{Listing: &vaultCols}, cascade.UseGrants(chainOnly{failingStore{}})), p: actor, want: cascade.ErrNoListing},
		"grant query fails":    {g: gate(none, cascade.TypeOptions{Listing: &vaultCols}, cascade.UseGrants(failingStore{})), p: actor, want: errStore},
		"permission fails":     {g: gate(failingStore{}, cascade.TypeOptions{Listing: &vaultCols}), p: actor, want: errStore},
		"listable tiers fails": {g: gate(none, cascade.TypeOptions{Listing: &vaultCols, Reach: &failingTiers{}}), p: actor, want: errStore},
		"guest tiers fail":     {g: gate(none, cascade.TypeOptions{Listing: &vaultCols, Reach: &failingTiers{}}), p: nil, want: errStore},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := c.g.Listing(ctx, c.p, cascade.Type("vault"))
			if !errors.Is(err, c.want) {
				t.Errorf("got %v, want %v", err, c.want)
			}
		})
	}
}

// The tenant tier lists to a member of the listing's team, and a membership error is an error.
func TestDefaultReachListsTenantToMembers(t *testing.T) {
	ctx := cascade.WithTeam(context.Background(), team1)
	members := membersFunc(func(_ context.Context, p cascade.Ref, team string) (bool, error) {
		if p.ID == "err" {
			return false, errStore
		}
		return p.ID == "in" && team == team1, nil
	})
	d := &cascade.DefaultReach{Members: members}
	for id, want := range map[string][]string{"in": {cascade.TierTenant, cascade.TierPlatform}, "out": {cascade.TierPlatform}} {
		got, err := d.ListableTiers(ctx, user(id))
		if err != nil || !slices.Equal(got, want) {
			t.Errorf("%s: %v %v, want %v", id, got, err, want)
		}
	}
	if _, err := d.ListableTiers(ctx, user("err")); !errors.Is(err, errStore) {
		t.Errorf("membership error: %v", err)
	}
	if got, _ := (&cascade.DefaultReach{}).ListableTiers(ctx, user("in")); !slices.Equal(got, []string{cascade.TierPlatform}) {
		t.Errorf("no members in a team: %v", got)
	}
}

type membersFunc func(ctx context.Context, p cascade.Ref, team string) (bool, error)

func (f membersFunc) IsMember(ctx context.Context, p cascade.Ref, team string) (bool, error) {
	return f(ctx, p, team)
}

// Registration refuses listing columns that are not plain identifiers, and owner columns that do
// not say whose ids they hold.
func TestListingColumnsAreCheckedAtRegistration(t *testing.T) {
	bad := map[string]cascade.ListingColumns{
		"no table":            {},
		"table":               {Table: "vaults; DROP TABLE roles"},
		"key":                 {Table: "vaults", Key: "id--"},
		"team":                {Table: "vaults", Team: "team id"},
		"tier":                {Table: "vaults", Tier: `"visibility"`},
		"listed":              {Table: "vaults", Tier: "visibility", Listed: "listed)"},
		"listed with no tier": {Table: "vaults", Listed: "listed"},
		"owner id":            {Table: "vaults", Owner: cascade.OwnerColumns{ID: "user_id OR 1=1", Is: "user"}},
		"owner type":          {Table: "vaults", Owner: cascade.OwnerColumns{ID: "user_id", Type: "1type"}},
		"owner of no type":    {Table: "vaults", Owner: cascade.OwnerColumns{ID: "user_id"}},
		"owner type twice":    {Table: "vaults", Owner: cascade.OwnerColumns{ID: "user_id", Type: "user_type", Is: "user"}},
		"owner with no id":    {Table: "vaults", Owner: cascade.OwnerColumns{Is: "user"}},
		"join table":          {Table: "gadgets", Owner: cascade.OwnerColumns{ID: "user_id", Is: "user", Through: &cascade.OwnerTable{Name: "users.x", Record: "r"}}},
		"join record":         {Table: "gadgets", Owner: cascade.OwnerColumns{ID: "user_id", Is: "user", Through: &cascade.OwnerTable{Name: "userables"}}},
		"join record type":    {Table: "gadgets", Owner: cascade.OwnerColumns{ID: "user_id", Is: "user", Through: &cascade.OwnerTable{Name: "userables", Record: "r", RecordType: "t;"}}},
	}
	for name, cols := range bad {
		t.Run(name, func(t *testing.T) {
			err := cascade.NewGate(nil).Register(cascade.Type("vault"), cascade.TypeOptions{Listing: &cols})
			if !errors.Is(err, cascade.ErrRegistration) {
				t.Errorf("got %v, want a registration error", err)
			}
		})
	}
	// The key defaults to id, and the registered columns are a copy.
	cols := cascade.ListingColumns{Table: "vaults"}
	g := cascade.NewGate(nil)
	must(t, g.Register(cascade.Type("vault"), cascade.TypeOptions{Listing: &cols}))
	cols.Table = "changed"
	l, err := g.Listing(context.Background(), nil, cascade.Type("vault"))
	if err != nil || l.Columns.Key != "id" || l.Columns.Table != "vaults" {
		t.Errorf("listing columns %+v, %v", l.Columns, err)
	}
}

// --- Integer keys.

// intEnv has tables whose keys and owner ids are integers (BIGINT on PostgreSQL), as most hosts'
// are, while the store keeps ids as text: a single owner column (counters), a type and id pair
// (meters) and owners in a join table (tallies).
func intEnv(t *testing.T, b testdb.Backend) listEnv {
	t.Helper()
	e := newListEnv(t, b, nil)
	n := "INTEGER"
	if b.Dialect == sqlstore.Postgres {
		n = "BIGINT"
	}
	for _, stmt := range []string{
		`CREATE TABLE counters (id ` + n + ` PRIMARY KEY, user_id ` + n + `)`,
		`CREATE TABLE meters (id ` + n + ` PRIMARY KEY, user_type VARCHAR(255), user_id ` + n + `)`,
		`CREATE TABLE tallies (id ` + n + ` PRIMARY KEY)`,
		`CREATE TABLE tally_owners (tally_id ` + n + `, tally_type VARCHAR(255), owner_type VARCHAR(255), owner_id ` + n + `)`,
	} {
		e.insert(t, stmt)
	}
	for typ, cols := range map[string]cascade.ListingColumns{
		"counter": {Table: "counters", Owner: cascade.OwnerColumns{ID: "user_id", Is: "user"}},
		"meter":   {Table: "meters", Owner: cascade.OwnerColumns{ID: "user_id", Type: "user_type"}},
		"tally": {Table: "tallies", Owner: cascade.OwnerColumns{ID: "owner_id", Type: "owner_type",
			Through: &cascade.OwnerTable{Name: "tally_owners", Record: "tally_id", RecordType: "tally_type"}}},
	} {
		must(t, e.gate.Register(cascade.Type(typ), cascade.TypeOptions{Listing: &cols}))
	}
	return e
}

// share allows actor view on rows 3 and 4 of typ, and denies it on rows 1 (owned) and 4.
func (e listEnv) share(t *testing.T, typ string) {
	t.Helper()
	ctx := context.Background()
	for id, effect := range map[string]cascade.Effect{"3": allowE, "4": allowE} {
		must(t, e.store.Grant(ctx, cascade.Ref{Type: typ, ID: id}, *actor, viewG, effect))
	}
	for _, id := range []string{"1", "4"} {
		must(t, e.store.Grant(ctx, cascade.Ref{Type: typ, ID: id}, *actor, viewG, denyE))
	}
	e.grant(t, actor, team1, typ+".own.view")
}

// Integer key and owner columns compare with the store's text ids: the allow list, the deny list,
// a single owner column, a type and id pair, and a join table.
func TestListingIntegerKeys(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := intEnv(t, b)
		e.insert(t, `INSERT INTO counters (id, user_id) VALUES (1, 2), (2, 2), (3, 1), (4, 1), (5, 1)`)
		e.insert(t, `INSERT INTO meters (id, user_type, user_id) VALUES (1, 'user', 2), (2, 'user', 2), (3, 'user', 1), (4, 'user', 1), (5, 'team', 2)`)
		e.insert(t, `INSERT INTO tallies (id) VALUES (1), (2), (3), (4), (5), (6)`)
		e.insert(t, `INSERT INTO tally_owners (tally_id, tally_type, owner_type, owner_id) VALUES
			(1, 'tally', 'user', 2), (2, 'tally', 'user', 2), (2, 'tally', 'user', 1), (3, 'tally', 'user', 1),
			(5, 'tally', 'team', 2), (6, 'counter', 'user', 2)`)
		for _, typ := range []string{"counter", "meter", "tally"} {
			t.Run(typ, func(t *testing.T) {
				wantIDs(t, e.list(t, team1, actor, typ))
				e.share(t, typ)
				// 1 and 2 are actor's own (a deny never hides them), 3 is allowed, 4 allowed and
				// denied; 5 belongs to a principal of another type with actor's id.
				wantIDs(t, e.list(t, team1, actor, typ), "1", "2", "3")
			})
		}
	})
}
