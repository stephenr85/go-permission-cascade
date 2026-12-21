package cascade_test

import (
	"context"
	"testing"

	cascade "github.com/stephenr85/go-permission-cascade"
	"github.com/stephenr85/go-permission-cascade/internal/testdb"
	"github.com/stephenr85/go-permission-cascade/sqlstore"
)

const team1 = "1"

// --- Ports CascadeResolutionTest.php, acting in team 1.

// "grants a class-level permission across every instance"
func TestClassPermissionCoversEveryRecord(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newEnv(t, b, sqlstore.Config{})
		e.grant(t, owner, team1, "widget.update")
		for _, w := range []widget{{id: "a", saved: true}, {id: "b", saved: true}} {
			if !e.allowsIn(t, team1, owner, cascade.Update, w) {
				t.Errorf("widget %s", w.id)
			}
		}
	})
}

// "grants an instance-level permission for only that instance"
func TestInstancePermissionCoversOnlyItsRecord(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newEnv(t, b, sqlstore.Config{})
		a, bb := widget{id: "a", saved: true}, widget{id: "b", saved: true}
		e.grant(t, owner, team1, cascade.Name(a, "update"))
		if !e.allowsIn(t, team1, owner, cascade.Update, a) || e.allowsIn(t, team1, owner, cascade.Update, bb) {
			t.Error("instance permission")
		}
	})
}

// "grants an ownership permission only for records the user owns via user_id"
func TestOwnPermissionCoversOwnedRecordsSingleOwnerColumn(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newEnv(t, b, sqlstore.Config{})
		e.grant(t, owner, team1, "widget.own.update")
		mine := widget{id: "mine", userID: owner.ID, saved: true}
		theirs := widget{id: "theirs", userID: other.ID, saved: true}
		if !e.allowsIn(t, team1, owner, cascade.Update, mine) || e.allowsIn(t, team1, owner, cascade.Update, theirs) {
			t.Error("own via owner column")
		}
	})
}

// "grants an ownership permission for records owned via the HasUser morph pivot"
// (and HasUserTest.php: an owner list read from storage, freshly loaded).
func TestOwnPermissionCoversOwnedRecordsOwnerList(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newEnv(t, b, sqlstore.Config{})
		e.grant(t, owner, team1, "gadget.own.update")
		mine := e.gadget(t, "mine", owner)
		theirs := e.gadget(t, "theirs", other)
		shared := e.gadget(t, "shared", other, owner)
		if !e.allowsIn(t, team1, owner, cascade.Update, mine) || e.allowsIn(t, team1, owner, cascade.Update, theirs) {
			t.Error("own via owner list")
		}
		if !e.allowsIn(t, team1, owner, cascade.Update, shared) {
			t.Error("any member of the owner list is an owner")
		}
	})
}

// The type-and-id owner pair (MorphOwnerTest.php's "through own" case): the owner's type counts,
// so a principal of another type with the same id owns nothing.
func TestOwnPermissionCoversOwnedRecordsOwnerPair(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newEnv(t, b, sqlstore.Config{})
		e.grant(t, owner, team1, "stamp.own.update")
		team := &cascade.Ref{Type: "team", ID: owner.ID}
		e.grant(t, team, team1, "stamp.own.update")
		mine := stamp{id: "1", userType: "user", userID: owner.ID, saved: true}
		if !e.allowsIn(t, team1, owner, cascade.Update, mine) {
			t.Error("owner pair")
		}
		if e.allowsIn(t, team1, team, cascade.Update, mine) {
			t.Error("the same id of another type must not own")
		}
	})
}

// "denies when the user holds no matching permission"
func TestNoPermissionRefuses(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newEnv(t, b, sqlstore.Config{})
		mine := widget{id: "a", userID: owner.ID, saved: true}
		for _, a := range []cascade.Ability{cascade.View, cascade.Update, cascade.Delete, cascade.Restore, cascade.ForceDelete} {
			if e.allowsIn(t, team1, owner, a, mine) {
				t.Errorf("%s: owning without {type}.own.{action} must not allow", a)
			}
		}
	})
}

func TestEveryStandardAbilityAsksItsAction(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newEnv(t, b, sqlstore.Config{})
		w := widget{id: "a", saved: true}
		for _, a := range []cascade.Ability{cascade.View, cascade.Update, cascade.Delete, cascade.Restore, cascade.ForceDelete} {
			if e.allowsIn(t, team1, owner, a, w) {
				t.Fatalf("%s allowed before the grant", a)
			}
			e.grant(t, owner, team1, cascade.Name(cascade.Type("widget"), a.Action()))
			if !e.allowsIn(t, team1, owner, a, w) {
				t.Errorf("%s: widget.%s should allow", a, a.Action())
			}
		}
	})
}

func TestAGuestGetsNoTokenRung(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newEnv(t, b, sqlstore.Config{})
		w := widget{id: "a", saved: true}
		for _, a := range []cascade.Ability{cascade.ViewAny, cascade.View, cascade.Create, cascade.Update} {
			if e.allowsIn(t, team1, nil, a, w) {
				t.Errorf("%s: a guest must be refused", a)
			}
		}
	})
}

// --- Ports TeamScopingTest.php.

// "scopes a permission to the team it was granted in"
func TestPermissionCountsOnlyInItsTeam(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newEnv(t, b, sqlstore.Config{})
		w := widget{id: "a", userID: owner.ID, saved: true}
		e.grant(t, owner, "1", "widget.update")
		if !e.allowsIn(t, "1", owner, cascade.Update, w) {
			t.Error("team 1")
		}
		if e.allowsIn(t, "2", owner, cascade.Update, w) {
			t.Error("a grant in team 1 must not count in team 2")
		}
		if e.allowsIn(t, "", owner, cascade.Update, w) {
			t.Error("a grant in team 1 must not count outside every team")
		}
	})
}

// "uses the configured team foreign key"
func TestTeamColumnIsConfigurable(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newEnv(t, b, sqlstore.Config{TeamColumn: "firm_id"})
		w := widget{id: "a", saved: true}
		e.grant(t, owner, "1", "widget.update")
		if !e.allowsIn(t, "1", owner, cascade.Update, w) || e.allowsIn(t, "2", owner, cascade.Update, w) {
			t.Error("team scoping on a renamed column")
		}
		var n int
		if err := e.db.QueryRow(`SELECT COUNT(*) FROM model_has_permissions WHERE firm_id = '1'`).Scan(&n); err != nil || n != 1 {
			t.Errorf("the grant should sit in firm_id: n=%d err=%v", n, err)
		}
	})
}

func TestGlobalRoleCountsInTheTeamItIsAssignedIn(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newEnv(t, b, sqlstore.Config{})
		ctx := context.Background()
		w := widget{id: "a", saved: true}
		must(t, e.store.CreateRole(ctx, "", "editor"))
		must(t, e.store.GivePermissionToRole(ctx, "", "editor", "widget.update"))

		must(t, e.store.AssignRole(ctx, *owner, "1", "editor"))
		if !e.allowsIn(t, "1", owner, cascade.Update, w) || e.allowsIn(t, "2", owner, cascade.Update, w) {
			t.Error("a global role assigned in team 1 counts in team 1 only")
		}

		must(t, e.store.AssignRole(ctx, *other, "", "editor"))
		for _, team := range []string{"1", "2", ""} {
			if !e.allowsIn(t, team, other, cascade.Update, w) {
				t.Errorf("a global role assigned in no team counts in every team (team %q)", team)
			}
		}
	})
}

func TestTeamRoleCountsInItsTeam(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newEnv(t, b, sqlstore.Config{})
		ctx := context.Background()
		w := widget{id: "a", saved: true}
		must(t, e.store.CreateRole(ctx, "1", "admin"))
		must(t, e.store.GivePermissionToRole(ctx, "1", "admin", "widget.delete"))
		must(t, e.store.AssignRole(ctx, *owner, "1", "admin"))
		if !e.allowsIn(t, "1", owner, cascade.Delete, w) || e.allowsIn(t, "2", owner, cascade.Delete, w) {
			t.Error("team role")
		}
	})
}

// A record's own team decides, with the store behind the gate.
func TestARecordsTeamDecidesWithTheStore(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newEnv(t, b, sqlstore.Config{})
		must(t, e.gate.Register(cascade.Type("doc"), cascade.TypeOptions{}))
		e.grant(t, owner, "2", "doc.update")
		inTeam1 := teamed{record{typ: "doc", key: "1", team: "1", hasTeam: true, saved: true}}
		if e.allowsIn(t, "2", owner, cascade.Update, inTeam1) {
			t.Error("a right in team 2 must not reach team 1's record")
		}
	})
}

// --- Ports UnsavedModelPolicyTest.php for rungs 1 to 3. Its credential-scope halves are out of
// scope; its reach and grant cases come with rung 4.

// "does not query ownership for an unsaved membership-owned prototype"
func TestUnsavedRecordIsNotAskedForOwners(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newEnv(t, b, sqlstore.Config{})
		e.grant(t, owner, team1, "gadget.own.update")
		loads := 0
		proto := gadget{db: e.db, loads: &loads}
		if e.allowsIn(t, team1, owner, cascade.Update, proto) || loads != 0 {
			t.Errorf("allowed or loaded owners (%d loads)", loads)
		}
	})
}

// "can deny a prototype when its ownership table is not installed"
func TestUnsavedRecordIsRefusedWithoutOwnershipStorage(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newEnv(t, b, sqlstore.Config{})
		e.grant(t, owner, team1, "gadget.own.update")
		must(t, exec(e, `DROP TABLE userables`))
		if e.allowsIn(t, team1, owner, cascade.Update, gadget{db: e.db}) {
			t.Error("allowed")
		}
	})
}

// "does not grant ownership from an unsaved models loaded owner relation"
func TestUnsavedRecordsLoadedOwnersDoNotCount(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newEnv(t, b, sqlstore.Config{})
		e.grant(t, owner, team1, "gadget.own.update")
		proto := gadget{db: e.db, preloaded: []cascade.Ref{*owner}}
		if e.allowsIn(t, team1, owner, cascade.Update, proto) {
			t.Error("allowed")
		}
	})
}

// "does not grant scalar ownership before persistence"
func TestUnsavedRecordsOwnerColumnDoesNotCount(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newEnv(t, b, sqlstore.Config{})
		e.grant(t, owner, team1, "widget.own.update")
		if e.allowsIn(t, team1, owner, cascade.Update, widget{userID: owner.ID}) {
			t.Error("allowed")
		}
	})
}

// "does not grant inherent morph stewardship before persistence" (re-tested with rung 4).
func TestUnsavedRecordsOwnerPairDoesNotCount(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newEnv(t, b, sqlstore.Config{})
		e.grant(t, owner, team1, "stamp.own.delete")
		if e.allowsIn(t, team1, owner, cascade.Delete, stamp{userType: "user", userID: owner.ID}) {
			t.Error("allowed")
		}
	})
}

// "does not mistake a preassigned key for a persisted instance"
func TestPreassignedKeyIsNotPersisted(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newEnv(t, b, sqlstore.Config{})
		proto := widget{id: "777", userID: owner.ID}
		e.grant(t, owner, team1, "widget.777.update")
		e.grant(t, owner, team1, "widget.own.update")
		if e.allowsIn(t, team1, owner, cascade.Update, proto) {
			t.Error("an assigned key must not unlock the instance or owner rung")
		}
	})
}

// "retains class authority for a prototype"
func TestUnsavedRecordKeepsClassAuthority(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newEnv(t, b, sqlstore.Config{})
		e.grant(t, owner, team1, "widget.update")
		if !e.allowsIn(t, team1, owner, cascade.Update, widget{}) {
			t.Error("class permission should allow a prototype")
		}
		if !e.allowsIn(t, team1, owner, cascade.Update, cascade.Type("widget")) {
			t.Error("class permission should allow a bare type")
		}
	})
}

// "keeps create and viewAny on their declared class permissions"
func TestCreateAndViewAnyUseClassPermissions(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newEnv(t, b, sqlstore.Config{})
		typ := cascade.Type("widget")
		if e.allowsIn(t, team1, owner, cascade.Create, typ) || e.allowsIn(t, team1, owner, cascade.ViewAny, typ) {
			t.Fatal("allowed before any grant")
		}
		e.grant(t, owner, team1, "widget.create")
		e.grant(t, owner, team1, "widget.own.view")
		if !e.allowsIn(t, team1, owner, cascade.Create, typ) || !e.allowsIn(t, team1, owner, cascade.ViewAny, typ) {
			t.Error("create on widget.create, viewAny on widget.own.view")
		}
		e.grant(t, other, team1, "widget.view")
		if !e.allowsIn(t, team1, other, cascade.ViewAny, typ) || e.allowsIn(t, team1, other, cascade.Create, typ) {
			t.Error("viewAny on widget.view; create needs widget.create")
		}
		if !e.allowsIn(t, team1, owner, cascade.Create, widget{}) {
			t.Error("create with an unsaved record as subject")
		}
	})
}

// "still authorizes persisted membership owners and denies non-owners"
func TestPersistedOwnerListStillResolves(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newEnv(t, b, sqlstore.Config{})
		e.grant(t, owner, team1, "gadget.own.update")
		mine, others := e.gadget(t, "mine", owner), e.gadget(t, "other")
		if !e.allowsIn(t, team1, owner, cascade.Update, mine) || e.allowsIn(t, team1, owner, cascade.Update, others) {
			t.Error("persisted owner list")
		}
	})
}

// "still exposes missing ownership storage when authorizing a persisted record"
func TestMissingOwnershipStorageIsAnErrorForAPersistedRecord(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newEnv(t, b, sqlstore.Config{})
		e.grant(t, owner, team1, "gadget.own.update")
		rec := e.gadget(t, "persisted")
		must(t, exec(e, `DROP TABLE userables`))
		ctx := cascade.WithTeam(context.Background(), team1)
		if ok, err := e.gate.Allows(ctx, owner, cascade.Update, rec); err == nil || ok {
			t.Errorf("want an error, got %v %v", ok, err)
		}
	})
}

// A broken connection makes the check fail with an error, never answer.
func TestBrokenConnectionIsAnError(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		e := newEnv(t, b, sqlstore.Config{})
		e.grant(t, owner, team1, "widget.update")
		must(t, e.db.Close())
		ctx := cascade.WithTeam(context.Background(), team1)
		for _, a := range []cascade.Ability{cascade.Update, cascade.ViewAny, cascade.Create} {
			d, err := e.gate.Check(ctx, owner, a, widget{id: "a", saved: true})
			if err == nil || d.Allowed() {
				t.Errorf("%s: want an error, got %s %v", a, d, err)
			}
		}
	})
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func exec(e *env, q string) error {
	_, err := e.db.Exec(q)
	return err
}
