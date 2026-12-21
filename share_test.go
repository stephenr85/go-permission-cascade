package cascade_test

import (
	"context"
	"errors"
	"testing"

	cascade "github.com/stephenr85/go-permission-cascade"
	"github.com/stephenr85/go-permission-cascade/internal/testdb"
	"github.com/stephenr85/go-permission-cascade/sqlstore"
)

// vault is a record under the directory ACL, after the PHP Vault fixture: a single owner, a reach
// tier, and an optional parent vault.
type vault struct {
	id, owner, tier string
	parent          *vault
	team            string // its own team, if any
}

func (v *vault) CascadeTeam() (string, bool) { return v.team, v.team != "" }

func (v *vault) CascadeType() string { return "vault" }
func (v *vault) CascadeKey() string  { return v.id }
func (v *vault) Persisted() bool     { return true }
func (v *vault) CascadeTier() string { return v.tier }
func (v *vault) CascadeOwners(context.Context) ([]cascade.Ref, error) {
	if v.owner == "" {
		return nil, nil
	}
	return []cascade.Ref{{Type: "user", ID: v.owner}}, nil
}
func (v *vault) CascadeContainers(context.Context) ([]cascade.Record, error) {
	var out []cascade.Record
	for p := v.parent; p != nil; p = p.parent {
		out = append(out, p)
	}
	return out, nil
}

// item has no owner of its own: its steward is its vault's owner (the PHP VaultItem).
type item struct {
	id string
	in *vault
}

func (i item) CascadeType() string { return "item" }
func (i item) CascadeKey() string  { return i.id }
func (i item) Persisted() bool     { return true }
func (i item) CascadeTier() string { return "" }
func (i item) CascadeContainers(ctx context.Context) ([]cascade.Record, error) {
	rest, _ := i.in.CascadeContainers(ctx)
	return append([]cascade.Record{i.in}, rest...), nil
}

// seal is a directory-ACL record owned through a type-and-id pair (the PHP Seal).
type seal struct{ id, userType, userID string }

func (s seal) CascadeType() string { return "seal" }
func (s seal) CascadeKey() string  { return s.id }
func (s seal) Persisted() bool     { return true }
func (s seal) CascadeTier() string { return "private" }
func (s seal) CascadeOwners(context.Context) ([]cascade.Ref, error) {
	return []cascade.Ref{{Type: s.userType, ID: s.userID}}, nil
}

// token is owned through a type-and-id pair with no tier: the PHP Stamp, whose owner is an inherent
// steward. Its type is registered with StewardshipOn.
type token struct{ id, userType, userID string }

func (t token) CascadeType() string { return "token" }
func (t token) CascadeKey() string  { return t.id }
func (t token) Persisted() bool     { return true }
func (t token) CascadeOwners(context.Context) ([]cascade.Ref, error) {
	return []cascade.Ref{{Type: t.userType, ID: t.userID}}, nil
}

// shareEnv is the store, and a gate wired to it for grants, acting in team 1. Neither principal
// holds any permission unless a test gives one: every case reaches rung 4.
type shareEnv struct {
	*env
}

// newShareEnv wires the store as the grant source when grants is true.
func newShareEnv(t *testing.T, b testdb.Backend, grants bool) shareEnv {
	t.Helper()
	e := newEnv(t, b, sqlstore.Config{})
	var options []cascade.GateOption
	if grants {
		options = append(options, cascade.UseGrants(e.store))
	}
	e.gate = cascade.NewGate(e.store, options...)
	for typ, s := range map[string]cascade.Stewardship{
		"vault": cascade.StewardshipAuto, "item": cascade.StewardshipAuto, "seal": cascade.StewardshipAuto,
		"token": cascade.StewardshipOn, "stamp": cascade.StewardshipAuto, "widget": cascade.StewardshipAuto,
	} {
		must(t, e.gate.Register(cascade.Type(typ), cascade.TypeOptions{Stewardship: s}))
	}
	return shareEnv{e}
}

func (e shareEnv) can(t *testing.T, p *cascade.Ref, a cascade.Ability, rec any) bool {
	t.Helper()
	return e.allowsIn(t, team1, p, a, rec)
}

func (e shareEnv) grantOn(t *testing.T, rec cascade.Record, to *cascade.Ref, ability cascade.GrantAbility, effect cascade.Effect) {
	t.Helper()
	must(t, e.store.Grant(context.Background(), ref(rec), *to, ability, effect))
}

func ref(rec cascade.Record) cascade.Ref {
	return cascade.Ref{Type: rec.CascadeType(), ID: rec.CascadeKey()}
}

var (
	actor   = other
	manage  = cascade.GrantManage
	viewG   = cascade.GrantView
	allowE  = cascade.EffectAllow
	denyE   = cascade.EffectDeny
	editing = []cascade.Ability{cascade.Update, cascade.Delete, cascade.Restore, cascade.ForceDelete}
)

// --- Ports the grant and steward cases of VisibilityResolutionTest.php.

// "lets the steward manage inherently, with no token and non-deniably"
func TestStewardIsInherentAndCannotBeDenied(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newShareEnv(t, b, true)
		v := &vault{id: "1", owner: owner.ID, tier: "private"}
		e.grantOn(t, v, owner, manage, denyE)
		e.grantOn(t, v, owner, viewG, denyE)
		for _, a := range append([]cascade.Ability{cascade.View}, editing...) {
			if !e.can(t, owner, a, v) {
				t.Errorf("%s: the steward should be allowed", a)
			}
		}
	})
}

// "denies a non-steward on a private vault with no grant"
func TestNonStewardWithNoGrantIsRefused(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newShareEnv(t, b, true)
		v := &vault{id: "1", owner: owner.ID, tier: "private"}
		if e.can(t, actor, cascade.View, v) || e.can(t, actor, cascade.Update, v) {
			t.Error("allowed")
		}
	})
}

// "allows a non-steward via a direct allow grant" and "treats manage as covering view"
func TestManageAllowCoversEveryAbility(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newShareEnv(t, b, true)
		v := &vault{id: "1", owner: owner.ID, tier: "private"}
		e.grantOn(t, v, actor, manage, allowE)
		for _, a := range append([]cascade.Ability{cascade.View}, editing...) {
			if !e.can(t, actor, a, v) {
				t.Errorf("%s: a manage grant should allow", a)
			}
		}
	})
}

// "does not let a view grant satisfy a manage request"
func TestViewAllowDoesNotGiveManage(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newShareEnv(t, b, true)
		v := &vault{id: "1", owner: owner.ID, tier: "private"}
		e.grantOn(t, v, actor, viewG, allowE)
		if !e.can(t, actor, cascade.View, v) {
			t.Error("view")
		}
		for _, a := range editing {
			if e.can(t, actor, a, v) {
				t.Errorf("%s: a view grant must not allow", a)
			}
		}
	})
}

// "lets a deny beat an allow at the same level": a view deny blocks manage too.
func TestDenyBeatsAllowAtOneLevel(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newShareEnv(t, b, true)
		v := &vault{id: "1", owner: owner.ID, tier: "private"}
		e.grantOn(t, v, actor, manage, allowE)
		e.grantOn(t, v, actor, viewG, denyE)
		if e.can(t, actor, cascade.View, v) || e.can(t, actor, cascade.Update, v) {
			t.Error("a view deny should refuse view and update")
		}
	})
}

// A manage deny leaves view from an allow at the same level.
func TestManageDenyLeavesView(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newShareEnv(t, b, true)
		v := &vault{id: "1", owner: owner.ID, tier: "private"}
		e.grantOn(t, v, actor, manage, allowE)
		e.grantOn(t, v, actor, manage, denyE)
		if !e.can(t, actor, cascade.View, v) {
			t.Error("a manage deny should leave view")
		}
		if e.can(t, actor, cascade.Update, v) {
			t.Error("a manage deny should refuse update")
		}
	})
}

// "inherits an allow grant from an ancestor when the vault has none"
func TestAllowIsInheritedFromAContainer(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newShareEnv(t, b, true)
		root := &vault{id: "1", owner: owner.ID, tier: "private"}
		parent := &vault{id: "2", owner: owner.ID, parent: root}
		child := &vault{id: "3", owner: owner.ID, parent: parent}
		e.grantOn(t, root, actor, viewG, allowE)
		if !e.can(t, actor, cascade.View, child) {
			t.Error("an allow two levels up should reach the child")
		}
	})
}

// "lets a nearer deny override an inherited allow (nearest-wins)"
func TestNearerDenyBeatsInheritedAllow(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newShareEnv(t, b, true)
		parent := &vault{id: "1", owner: owner.ID, tier: "private"}
		child := &vault{id: "2", owner: owner.ID, parent: parent}
		e.grantOn(t, parent, actor, viewG, allowE)
		e.grantOn(t, child, actor, viewG, denyE)
		if e.can(t, actor, cascade.View, child) {
			t.Error("the nearer deny should win")
		}
		if !e.can(t, actor, cascade.View, parent) {
			t.Error("the parent keeps its allow")
		}
	})
}

// And the other way: a nearer allow beats an inherited deny.
func TestNearerAllowBeatsInheritedDeny(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newShareEnv(t, b, true)
		parent := &vault{id: "1", owner: owner.ID, tier: "private"}
		child := &vault{id: "2", owner: owner.ID, parent: parent}
		e.grantOn(t, parent, actor, manage, denyE)
		e.grantOn(t, child, actor, manage, allowE)
		if !e.can(t, actor, cascade.Update, child) || e.can(t, actor, cascade.Update, parent) {
			t.Error("nearest wins")
		}
	})
}

// "resolves a grant to a role the actor holds"
func TestGrantToAHeldRoleApplies(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newShareEnv(t, b, true)
		ctx := context.Background()
		v := &vault{id: "1", owner: owner.ID, tier: "private"}
		must(t, e.store.CreateRole(ctx, team1, "editors"))
		must(t, e.store.AssignRole(ctx, *actor, team1, "editors"))
		must(t, e.store.GrantRole(ctx, ref(v), team1, "editors", manage, allowE))
		if !e.can(t, actor, cascade.Update, v) {
			t.Error("a grant to a held role should allow")
		}
		if e.can(t, owner, cascade.Delete, &vault{id: "2", owner: other.ID}) {
			t.Error("unrelated record")
		}
		must(t, e.store.RemoveRoleGrant(ctx, ref(v), team1, "editors", manage, allowE))
		if e.can(t, actor, cascade.Update, v) {
			t.Error("a removed grant should no longer allow")
		}
	})
}

// A grant to a role held only in another team does not apply.
func TestGrantToARoleHeldInAnotherTeamDoesNotApply(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newShareEnv(t, b, true)
		ctx := context.Background()
		v := &vault{id: "1", owner: owner.ID, tier: "private"}
		must(t, e.store.CreateRole(ctx, "", "editors"))
		must(t, e.store.AssignRole(ctx, *actor, "2", "editors"))
		must(t, e.store.GrantRole(ctx, ref(v), "", "editors", manage, allowE))
		if e.can(t, actor, cascade.Update, v) {
			t.Error("the role is held in team 2, the check runs in team 1")
		}
		if !e.allowsIn(t, "2", actor, cascade.Update, v) {
			t.Error("in team 2 the grant applies")
		}
	})
}

// A deny grant does not refuse a holder of the class or instance permission (anti-lockout).
func TestDenyDoesNotRefuseAClassOrInstanceHolder(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newShareEnv(t, b, true)
		v := &vault{id: "1", owner: owner.ID, tier: "private"}
		e.grantOn(t, v, actor, viewG, denyE)
		e.grantOn(t, v, other, viewG, denyE)
		e.grant(t, actor, team1, "vault.update")
		if !e.can(t, actor, cascade.Update, v) {
			t.Error("class permission")
		}
		third := &cascade.Ref{Type: "user", ID: "3"}
		e.grantOn(t, v, third, viewG, denyE)
		e.grant(t, third, team1, cascade.Name(v, "update"))
		if !e.can(t, third, cascade.Update, v) {
			t.Error("instance permission")
		}
	})
}

// A deny grant does not refuse an owner allowed by rung 3 on a type without inherent stewardship.
func TestDenyDoesNotRefuseTheOwnerRung(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newShareEnv(t, b, true)
		w := widget{id: "1", userID: owner.ID, saved: true}
		e.grant(t, owner, team1, "widget.own.update")
		e.grantOn(t, w, owner, viewG, denyE)
		if !e.can(t, owner, cascade.Update, w) {
			t.Error("rung 3 should allow")
		}
	})
}

// Without inherent stewardship (a type whose records are not Visible), an owner with no permission
// is refused, and a grant can still open the record to them.
func TestOwnerWithoutStewardshipNeedsAPermissionOrAGrant(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newShareEnv(t, b, true)
		w := widget{id: "1", userID: owner.ID, saved: true}
		if e.can(t, owner, cascade.Update, w) {
			t.Error("not a steward")
		}
		e.grantOn(t, w, owner, manage, allowE)
		if !e.can(t, owner, cascade.Update, w) {
			t.Error("a grant should allow")
		}
	})
}

// --- Ports StewardClimbTest.php.

// "lets the owning ancestor's steward manage a child that carries no owner trait itself"
func TestContainersOwnerStewardsARecordWithNoOwner(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newShareEnv(t, b, true)
		root := &vault{id: "1", owner: owner.ID, tier: "private"}
		unowned := &vault{id: "2", parent: root}
		i := item{id: "1", in: unowned}
		for _, a := range []cascade.Ability{cascade.View, cascade.Update} {
			if !e.can(t, owner, a, i) {
				t.Errorf("%s: the nearest owning container's owner should steward", a)
			}
		}
	})
}

// Only the nearest owning container counts: a farther owner does not steward.
func TestOnlyTheNearestOwningContainerStewards(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newShareEnv(t, b, true)
		root := &vault{id: "1", owner: other.ID, tier: "private"}
		near := &vault{id: "2", owner: owner.ID, parent: root}
		i := item{id: "1", in: near}
		if !e.can(t, owner, cascade.Update, i) || e.can(t, other, cascade.Update, i) {
			t.Error("the nearest owner stewards, the farther does not")
		}
	})
}

// "denies a non-owner of the ancestor on a child with no owner trait itself"
func TestNonOwnerOfTheContainerIsRefused(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newShareEnv(t, b, true)
		i := item{id: "1", in: &vault{id: "1", owner: owner.ID, tier: "private"}}
		if e.can(t, actor, cascade.View, i) || e.can(t, actor, cascade.Update, i) {
			t.Error("allowed")
		}
	})
}

// "lets the climbed ancestor steward manage non-deniably too"
func TestClimbedStewardCannotBeDenied(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newShareEnv(t, b, true)
		v := &vault{id: "1", owner: owner.ID, tier: "private"}
		i := item{id: "1", in: v}
		e.grantOn(t, i, owner, manage, denyE)
		e.grantOn(t, v, owner, viewG, denyE)
		if !e.can(t, owner, cascade.Update, i) {
			t.Error("the climbed steward should still manage")
		}
	})
}

// A record that owns itself is not stewarded by its container's owner.
func TestARecordsOwnOwnerStopsTheClimb(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newShareEnv(t, b, true)
		parent := &vault{id: "1", owner: other.ID, tier: "private"}
		child := &vault{id: "2", owner: owner.ID, parent: parent}
		if e.can(t, other, cascade.Update, child) {
			t.Error("the container's owner must not steward an owned record")
		}
	})
}

// --- Ports the owner cases of MorphOwnerTest.php.

// "lets the morph owner manage with ZERO tokens even without the directory ACL (inherent steward)"
func TestOwnerPairIsAStewardWhereStewardshipIsOn(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newShareEnv(t, b, true)
		tk := token{id: "1", userType: owner.Type, userID: owner.ID}
		for _, a := range []cascade.Ability{cascade.View, cascade.Update, cascade.Delete} {
			if !e.can(t, owner, a, tk) {
				t.Errorf("%s: owner", a)
			}
			if e.can(t, actor, a, tk) {
				t.Errorf("%s: non-owner", a)
			}
		}
		// The same id of another principal type owns nothing.
		if e.can(t, &cascade.Ref{Type: "service", ID: owner.ID}, cascade.Update, tk) {
			t.Error("type mismatch")
		}
	})
}

// "lets the morph-pair steward manage with zero tokens and denies a non-owner"
func TestOwnerPairIsAStewardOfAVisibleRecord(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newShareEnv(t, b, true)
		s := seal{id: "1", userType: owner.Type, userID: owner.ID}
		if !e.can(t, owner, cascade.View, s) || !e.can(t, owner, cascade.Update, s) {
			t.Error("owner")
		}
		if e.can(t, actor, cascade.View, s) || e.can(t, actor, cascade.Update, s) {
			t.Error("non-owner")
		}
	})
}

// "keeps the morph-pair steward non-deniable against an explicit deny grant (anti-lockout)"
func TestOwnerPairStewardCannotBeDenied(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newShareEnv(t, b, true)
		s := seal{id: "1", userType: owner.Type, userID: owner.ID}
		tk := token{id: "1", userType: owner.Type, userID: owner.ID}
		e.grantOn(t, s, owner, manage, denyE)
		e.grantOn(t, tk, owner, viewG, denyE)
		if !e.can(t, owner, cascade.Update, s) || !e.can(t, owner, cascade.Update, tk) {
			t.Error("the steward should still manage")
		}
	})
}

// "allows the morph owner through the own rung and denies a non-owner" (the token-gated path).
func TestOwnerPairWithoutStewardshipUsesTheOwnRung(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newShareEnv(t, b, true)
		st := stamp{id: "1", userType: owner.Type, userID: owner.ID, saved: true}
		if e.can(t, owner, cascade.Update, st) {
			t.Error("stamp has no inherent stewardship")
		}
		for _, p := range []*cascade.Ref{owner, actor} {
			e.grant(t, p, team1, "stamp.own.view")
			e.grant(t, p, team1, "stamp.own.update")
		}
		if !e.can(t, owner, cascade.View, st) || !e.can(t, owner, cascade.Update, st) {
			t.Error("owner with own tokens")
		}
		if e.can(t, actor, cascade.View, st) || e.can(t, actor, cascade.Update, st) {
			t.Error("non-owner with own tokens")
		}
	})
}

func TestStewardshipOffRefusesAVisibleRecordsOwner(t *testing.T) {
	g := cascade.NewGate(nil)
	must(t, g.Register(cascade.Type("vault"), cascade.TypeOptions{Stewardship: cascade.StewardshipOff}))
	if ok, err := g.Allows(context.Background(), owner, cascade.Update, &vault{id: "1", owner: owner.ID}); ok || err != nil {
		t.Errorf("got %v %v", ok, err)
	}
	if err := g.Register(cascade.Type("other"), cascade.TypeOptions{Stewardship: 7}); !errors.Is(err, cascade.ErrRegistration) {
		t.Errorf("unknown stewardship: %v", err)
	}
}

// --- Ports GrantModelSeamTest.php.

// "resolves steward and reach tier with the grant rung inert when no grant model is configured"
// (the tier half comes with the reach rung).
func TestWithNoGrantSourceTheStewardResolvesAndGrantsAreInert(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newShareEnv(t, b, false)
		v := &vault{id: "1", owner: owner.ID, tier: "private"}
		e.grantOn(t, v, actor, manage, allowE) // in the table, but no source is wired
		e.grantOn(t, v, owner, manage, denyE)
		must(t, exec(e.env, `DROP TABLE access_grants`)) // nothing may read it
		if !e.can(t, owner, cascade.Update, v) {
			t.Error("the steward should resolve")
		}
		if e.can(t, actor, cascade.View, v) {
			t.Error("the grant step should be inert")
		}
	})
}

// --- Failures surface as errors.

type failing struct{ vault }

func (f *failing) CascadeContainers(context.Context) ([]cascade.Record, error) {
	return nil, errors.New("containers unavailable")
}

func TestAFailingGrantSourceOrContainerIsAnError(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newShareEnv(t, b, true)
		ctx := cascade.WithTeam(context.Background(), team1)
		v := &vault{id: "1", owner: owner.ID, tier: "private"}
		must(t, exec(e.env, `DROP TABLE access_grants`))
		if _, err := e.gate.Check(ctx, actor, cascade.View, v); err == nil {
			t.Error("a missing grants table should be an error")
		}
		if ok, err := e.gate.Allows(ctx, owner, cascade.View, v); !ok || err != nil {
			t.Errorf("the steward is decided before grants are read: %v %v", ok, err)
		}
		f := &failing{vault{id: "2", tier: "private"}}
		if _, err := e.gate.Check(ctx, actor, cascade.View, f); err == nil {
			t.Error("failing containers should be an error")
		}
	})
}
