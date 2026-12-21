package cascade_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	cascade "github.com/stephenr85/go-permission-cascade"
	"github.com/stephenr85/go-permission-cascade/internal/testdb"
)

// openResolver opens view on its open tiers to anyone, guests included, and lists only listed ones:
// the PHP PublicReachResolver ("public" listed, "unlisted" reachable by link). It counts its calls.
type openResolver struct {
	open, listed []string
	calls        int
	err          error
}

func (r *openResolver) Grants(_ context.Context, tier string, ability cascade.GrantAbility, _ *cascade.Ref, _ cascade.Record) (bool, error) {
	r.calls++
	return ability == cascade.GrantView && slices.Contains(r.open, tier), r.err
}

func (r *openResolver) ListableTiers(context.Context, *cascade.Ref) ([]string, error) {
	return r.listed, nil
}

func publicResolver() *openResolver {
	return &openResolver{open: []string{"public", "unlisted"}, listed: []string{"public"}}
}

// withGate replaces e's gate with one wired to the store for grants plus options, registering the
// share types again; vault takes typeReach as its own resolver.
func withGate(t *testing.T, e shareEnv, typeReach cascade.ReachResolver, options ...cascade.GateOption) {
	t.Helper()
	e.gate = cascade.NewGate(e.store, append([]cascade.GateOption{cascade.UseGrants(e.store)}, options...)...)
	must(t, e.gate.Register(cascade.Type("vault"), cascade.TypeOptions{Reach: typeReach}))
	for _, typ := range []string{"item", "widget"} {
		must(t, e.gate.Register(cascade.Type(typ), cascade.TypeOptions{}))
	}
}

// draft is a vault that has not been saved.
type draft struct{ *vault }

func (draft) Persisted() bool { return false }

// --- Ports the tier cases of VisibilityResolutionTest.php.

// "opens view to any member on a platform tier but gates manage on the admin token"
func TestPlatformTierOpensViewAndGatesManage(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newShareEnv(t, b, true)
		v := &vault{id: "1", owner: owner.ID, tier: cascade.TierPlatform}
		if !e.can(t, actor, cascade.View, v) {
			t.Error("view")
		}
		if e.can(t, actor, cascade.Update, v) {
			t.Error("update without the platform permission")
		}
		e.grant(t, actor, team1, cascade.DefaultPlatformManage)
		for _, a := range editing {
			if !e.can(t, actor, a, v) {
				t.Errorf("%s with the platform permission", a)
			}
		}
	})
}

// The platform permission's name is configurable, and only its holder manages by tier.
func TestPlatformManagePermissionIsConfigurable(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newShareEnv(t, b, true)
		withGate(t, e, nil, cascade.UseReach(&cascade.DefaultReach{Permits: e.store, Members: e.store, PlatformManage: "site.admin"}))
		v := &vault{id: "1", owner: owner.ID, tier: cascade.TierPlatform}
		third := &cascade.Ref{Type: "user", ID: "3"}
		e.grant(t, actor, team1, cascade.DefaultPlatformManage)
		e.grant(t, third, team1, "site.admin")
		if e.can(t, actor, cascade.Update, v) {
			t.Error("the default name no longer manages")
		}
		if !e.can(t, third, cascade.Update, v) {
			t.Error("the configured name manages")
		}
		if !e.can(t, actor, cascade.View, v) {
			t.Error("view stays open")
		}
	})
}

// "opens view but not manage to any member on a tenant tier" (a record with no team of its own)
func TestTenantTierOpensViewNotManage(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newShareEnv(t, b, true)
		v := &vault{id: "1", owner: owner.ID, tier: cascade.TierTenant}
		if !e.can(t, actor, cascade.View, v) {
			t.Error("view")
		}
		for _, a := range editing {
			if e.can(t, actor, a, v) {
				t.Errorf("%s: a tenant tier never manages", a)
			}
		}
	})
}

// "inherits the effective tier up the chain while NULL"
func TestEmptyTierInheritsTheContainers(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newShareEnv(t, b, true)
		root := &vault{id: "1", owner: owner.ID, tier: cascade.TierTenant}
		parent := &vault{id: "2", owner: owner.ID, parent: root}
		child := &vault{id: "3", owner: owner.ID, parent: parent}
		if !e.can(t, actor, cascade.View, child) {
			t.Error("the child inherits tenant from two levels up")
		}
		if !e.can(t, actor, cascade.View, item{id: "1", in: child}) {
			t.Error("an item inherits it too")
		}
		walled := &vault{id: "4", owner: owner.ID, tier: cascade.TierPrivate, parent: root}
		if e.can(t, actor, cascade.View, walled) || e.can(t, actor, cascade.View, &vault{id: "5", parent: walled}) {
			t.Error("a nearer tier of its own wins")
		}
	})
}

// A tenant record of team A opens to a member of team A, not to a member of team B only, and not
// to a holder of a role assigned in no team.
func TestTenantTierOpensToTheRecordsTeamOnly(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newShareEnv(t, b, true)
		ctx := context.Background()
		inA := &cascade.Ref{Type: "user", ID: "10"}
		inB := &cascade.Ref{Type: "user", ID: "11"}
		global := &cascade.Ref{Type: "user", ID: "12"}
		must(t, e.store.CreateRole(ctx, "", "member"))
		must(t, e.store.AssignRole(ctx, *inA, "A", "member"))
		must(t, e.store.AssignRole(ctx, *inB, "B", "member"))
		must(t, e.store.AssignRole(ctx, *global, "", "member"))
		v := &vault{id: "1", owner: owner.ID, tier: cascade.TierTenant, team: "A"}
		for _, team := range []string{"", "A", "B"} { // the record's team wins over the context's
			if !e.allowsIn(t, team, inA, cascade.View, v) {
				t.Errorf("in %q: a member of A", team)
			}
			if e.allowsIn(t, team, inB, cascade.View, v) {
				t.Errorf("in %q: a member of B only", team)
			}
			if e.allowsIn(t, team, global, cascade.View, v) {
				t.Errorf("in %q: a role held in no team", team)
			}
		}
		if e.allowsIn(t, "A", inA, cascade.Update, v) {
			t.Error("a member does not manage by tier")
		}
	})
}

// A member of the record's team is walled off from a tenant record by a deny grant: a deny refuses
// the tier too.
func TestDenyGrantRefusesTheTier(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newShareEnv(t, b, true)
		ctx := context.Background()
		must(t, e.store.CreateRole(ctx, "", "member"))
		for _, p := range []*cascade.Ref{actor, owner} {
			must(t, e.store.AssignRole(ctx, *p, "A", "member"))
		}
		project := &vault{id: "1", owner: owner.ID, tier: cascade.TierTenant, team: "A"}
		e.grantOn(t, project, actor, viewG, denyE)
		if e.can(t, actor, cascade.View, project) {
			t.Error("the deny should refuse the tenant tier")
		}
		if !e.can(t, owner, cascade.View, project) {
			t.Error("the steward is untouched")
		}
		third := &cascade.Ref{Type: "user", ID: "3"}
		must(t, e.store.AssignRole(ctx, *third, "A", "member"))
		if !e.can(t, third, cascade.View, project) {
			t.Error("another member still views")
		}

		// Inherited: a deny on the container refuses a record inside that inherits its tier.
		inside := item{id: "1", in: project}
		if e.can(t, actor, cascade.View, inside) || !e.can(t, third, cascade.View, inside) {
			t.Error("a deny on the container")
		}

		// A manage deny on a platform record refuses even the platform permission's manage, and
		// leaves view.
		site := &vault{id: "2", owner: owner.ID, tier: cascade.TierPlatform}
		e.grant(t, actor, team1, cascade.DefaultPlatformManage)
		e.grantOn(t, site, actor, manage, denyE)
		if e.can(t, actor, cascade.Update, site) || !e.can(t, actor, cascade.View, site) {
			t.Error("a manage deny on a platform record")
		}
	})
}

// --- Ports the per-record cases of ReachAndAnonymousTest.php.

// "grants an anonymous viewer nothing under the default reach vocabulary"
func TestDefaultResolverGivesAGuestNothing(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newShareEnv(t, b, true)
		for _, tier := range []string{cascade.TierTenant, cascade.TierPlatform, cascade.TierPrivate, ""} {
			v := &vault{id: "1", owner: owner.ID, tier: tier}
			if e.can(t, nil, cascade.View, v) {
				t.Errorf("guest on %q", tier)
			}
		}
		tiers, err := (&cascade.DefaultReach{}).ListableTiers(context.Background(), nil)
		if err != nil || tiers != nil {
			t.Errorf("guest listable tiers: %v %v", tiers, err)
		}
		tiers, _ = (&cascade.DefaultReach{}).ListableTiers(context.Background(), actor)
		if !slices.Equal(tiers, []string{cascade.TierTenant, cascade.TierPlatform}) {
			t.Errorf("signed-in listable tiers: %v", tiers)
		}
	})
}

// "lets an anonymous viewer see a public record but not a private one" and "lets an anonymous
// viewer reach an UNLISTED record directly"
func TestAResolverCanOpenATierToGuests(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newShareEnv(t, b, true)
		withGate(t, e, nil, cascade.UseReach(publicResolver()))
		for tier, want := range map[string]bool{"public": true, "unlisted": true, cascade.TierPrivate: false, cascade.TierTenant: false} {
			v := &vault{id: "1", owner: owner.ID, tier: tier}
			if got := e.can(t, nil, cascade.View, v); got != want {
				t.Errorf("guest view on %q: got %v", tier, got)
			}
			if e.can(t, nil, cascade.Update, v) {
				t.Errorf("guest update on %q", tier)
			}
		}
	})
}

// "never widens manage via reach — a public tier grants view only" and "still lets a member see a
// public row ... with zero tokens"
func TestReachNeverWidensManageUnlessTheResolverSays(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newShareEnv(t, b, true)
		withGate(t, e, nil, cascade.UseReach(publicResolver()))
		v := &vault{id: "1", owner: owner.ID, tier: "public"}
		if !e.can(t, actor, cascade.View, v) {
			t.Error("a signed-in viewer with no permission views a public record")
		}
		for _, a := range editing {
			if e.can(t, actor, a, v) {
				t.Errorf("%s through a view-only tier", a)
			}
		}
	})
}

// A type's own resolver wins over the gate's.
func TestATypesResolverWinsOverTheGates(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newShareEnv(t, b, true)
		gateWide := &openResolver{open: []string{"public"}}
		own := &openResolver{open: []string{"members"}}
		withGate(t, e, own, cascade.UseReach(gateWide))
		if e.can(t, actor, cascade.View, &vault{id: "1", tier: "public"}) {
			t.Error("the gate's resolver should not answer for vault")
		}
		if !e.can(t, actor, cascade.View, &vault{id: "1", tier: "members"}) {
			t.Error("vault's own resolver")
		}
		if gateWide.calls != 0 || own.calls != 2 {
			t.Errorf("calls: gate %d, own %d", gateWide.calls, own.calls)
		}
	})
}

// A record that is not Visible has no tier step, even inside a Visible container.
func TestARecordThatIsNotVisibleHasNoTier(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newShareEnv(t, b, true)
		r := publicResolver()
		withGate(t, e, nil, cascade.UseReach(r))
		if e.can(t, nil, cascade.View, widget{id: "1", userID: owner.ID, saved: true}) ||
			e.can(t, actor, cascade.View, widget{id: "1", userID: owner.ID, saved: true}) {
			t.Error("allowed")
		}
		if r.calls != 0 {
			t.Errorf("the resolver was asked %d times", r.calls)
		}
	})
}

// --- Ports the guest case of UnsavedModelPolicyTest.php: "does not resolve public reach or grants
// on an unsaved ACL model".
func TestAnUnsavedRecordNeverReachesTheTier(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newShareEnv(t, b, true)
		r := publicResolver()
		withGate(t, e, nil, cascade.UseReach(r))
		must(t, exec(e.env, `DROP TABLE access_grants`)) // reading grants would be an error
		d := draft{&vault{id: "1", owner: actor.ID, tier: "public"}}
		for _, p := range []*cascade.Ref{nil, actor} {
			if e.can(t, p, cascade.View, d) {
				t.Errorf("%v: allowed on an unsaved record", p)
			}
		}
		if r.calls != 0 {
			t.Errorf("the resolver was asked %d times", r.calls)
		}
	})
}

// A resolver's error fails the check.
func TestAResolverErrorIsAnError(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newShareEnv(t, b, true)
		withGate(t, e, nil, cascade.UseReach(&openResolver{err: errors.New("down")}))
		if _, err := e.gate.Check(context.Background(), nil, cascade.View, &vault{id: "1", tier: "public"}); err == nil {
			t.Error("no error")
		}
	})
}

// A gate with no store behind it: platform view still opens, manage and a teamed tenant record
// open to no one.
func TestDefaultReachWithNoStore(t *testing.T) {
	g := cascade.NewGate(nil)
	must(t, g.Register(cascade.Type("vault"), cascade.TypeOptions{}))
	ctx := context.Background()
	for _, c := range []struct {
		v    *vault
		a    cascade.Ability
		want bool
	}{
		{&vault{id: "1", tier: cascade.TierPlatform}, cascade.View, true},
		{&vault{id: "1", tier: cascade.TierPlatform}, cascade.Update, false},
		{&vault{id: "1", tier: cascade.TierTenant}, cascade.View, true},
		{&vault{id: "1", tier: cascade.TierTenant, team: "A"}, cascade.View, false},
	} {
		if ok, err := g.Allows(ctx, actor, c.a, c.v); ok != c.want || err != nil {
			t.Errorf("%s on %q team %q: got %v %v", c.a, c.v.tier, c.v.team, ok, err)
		}
	}
}
