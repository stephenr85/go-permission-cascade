package cascade_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	cascade "github.com/stephenr85/go-permission-cascade"
)

var (
	owner = user("1")
	other = user("2")
)

func allows(t *testing.T, g *cascade.Gate, p *cascade.Ref, a cascade.Ability, subject any) bool {
	t.Helper()
	ok, err := g.Allows(context.Background(), p, a, subject)
	if err != nil {
		t.Fatalf("%s: %v", a, err)
	}
	return ok
}

func mustRegister(t *testing.T, g *cascade.Gate, typ string, opts cascade.TypeOptions) {
	t.Helper()
	if err := g.Register(cascade.Type(typ), opts); err != nil {
		t.Fatal(err)
	}
}

func mustDefine(t *testing.T, g *cascade.Gate, name cascade.Ability, fn cascade.Definition) {
	t.Helper()
	if err := g.Define(name, fn); err != nil {
		t.Fatal(err)
	}
}

// --- Ports CascadePolicyRegistrarTest.php. Its attribute discovery cases have no Go counterpart:
// a type is registered by one call, not found by scanning for an attribute.

// "registers a bare #[UseCascadePolicy] onto the base cascade with no overrides"
func TestRegisterWithNoOverridesUsesThePolicy(t *testing.T) {
	g := cascade.NewGate(nil)
	mustRegister(t, g, "folder", cascade.TypeOptions{Policy: ownerPolicy})
	folder := saved("folder", "1", owner.ID)

	if !allows(t, g, owner, cascade.View, folder) || allows(t, g, other, cascade.View, folder) {
		t.Error("view")
	}
	if !allows(t, g, owner, cascade.Update, folder) || allows(t, g, other, cascade.Update, folder) {
		t.Error("update")
	}
}

// "applies literal per-ability overrides ahead of the base cascade, leaving unnamed abilities to it"
func TestOverridesWinAndUnnamedAbilitiesReachThePolicy(t *testing.T) {
	g := cascade.NewGate(nil)
	mustRegister(t, g, "note", cascade.TypeOptions{
		Policy:    ownerPolicy,
		Overrides: map[cascade.Ability]bool{cascade.Create: true, cascade.Update: false},
	})
	note := saved("note", "1", owner.ID)

	if !allows(t, g, other, cascade.Create, cascade.Type("note")) {
		t.Error("create override should allow anyone")
	}
	if allows(t, g, owner, cascade.Update, note) {
		t.Error("update override should refuse even the owner")
	}
	if !allows(t, g, owner, cascade.View, note) || allows(t, g, other, cascade.View, note) {
		t.Error("view should reach the policy")
	}
}

// "keeps two attributed models from colliding on the shared static default-model-class"
func TestTwoRegisteredTypesDoNotCollide(t *testing.T) {
	g := cascade.NewGate(nil)
	mustRegister(t, g, "note", cascade.TypeOptions{Policy: ownerPolicy, Overrides: map[cascade.Ability]bool{cascade.Update: false}})
	mustRegister(t, g, "folder", cascade.TypeOptions{Policy: ownerPolicy})
	note, folder := saved("note", "1", owner.ID), saved("folder", "1", owner.ID)

	if !allows(t, g, owner, cascade.View, note) || !allows(t, g, owner, cascade.View, folder) {
		t.Error("view")
	}
	if allows(t, g, owner, cascade.Update, note) || !allows(t, g, owner, cascade.Update, folder) {
		t.Error("update: note's override must not reach folder")
	}
}

// "refuses an override naming an ability the configured policy cannot answer"
func TestOverrideOfNonStandardAbilityIsRefusedAtRegistration(t *testing.T) {
	g := cascade.NewGate(nil)
	err := g.Register(cascade.Type("badge"), cascade.TypeOptions{
		Policy:    ownerPolicy,
		Overrides: map[cascade.Ability]bool{"publish": true},
	})
	if !errors.Is(err, cascade.ErrRegistration) || !strings.Contains(err.Error(), "publish") {
		t.Fatalf("want a registration error naming publish, got %v", err)
	}
	// Nothing was registered: the type is unknown, so view falls to (no) definition and is refused.
	if allows(t, g, owner, cascade.View, saved("badge", "1", owner.ID)) {
		t.Error("a refused registration must not take effect")
	}
}

func TestRegisteringATypeOrDefiningANameTwiceIsAnError(t *testing.T) {
	g := cascade.NewGate(nil)
	mustRegister(t, g, "note", cascade.TypeOptions{Policy: ownerPolicy})
	if err := g.Register(cascade.Type("note"), cascade.TypeOptions{}); !errors.Is(err, cascade.ErrRegistration) {
		t.Errorf("second Register: %v", err)
	}
	mustDefine(t, g, "publish", func(context.Context, cascade.Request) (cascade.Decision, error) { return cascade.Allow, nil })
	if err := g.Define("publish", func(context.Context, cascade.Request) (cascade.Decision, error) { return cascade.Allow, nil }); !errors.Is(err, cascade.ErrRegistration) {
		t.Errorf("second Define: %v", err)
	}
}

// --- Ports CustomAbilityFallthroughTest.php. Every case runs with no hook and no permission held,
// so only the routing under test can answer.

func ownsFolder(_ context.Context, req cascade.Request) (cascade.Decision, error) {
	return cascade.Decide(req.Principal != nil && req.Subject.(record).owner == req.Principal.ID), nil
}

// "lets a hyphenated custom ability reach its Gate::define instead of being shadowed by the policy"
func TestHyphenatedCustomAbilityReachesItsDefinition(t *testing.T) {
	g := cascade.NewGate(nil)
	mustRegister(t, g, "folder", cascade.TypeOptions{Policy: ownerPolicy})
	mustDefine(t, g, "request-folders-access", func(ctx context.Context, req cascade.Request) (cascade.Decision, error) {
		d, err := ownsFolder(ctx, req)
		return cascade.Decide(d != cascade.Allow), err
	})
	folder := saved("folder", "1", owner.ID)

	if !allows(t, g, other, "request-folders-access", folder) || allows(t, g, owner, "request-folders-access", folder) {
		t.Error("request-folders-access")
	}
}

// "lets a DOTTED custom ability reach its Gate::define instead of being shadowed by the policy"
func TestDottedCustomAbilityReachesItsDefinition(t *testing.T) {
	g := cascade.NewGate(nil)
	mustRegister(t, g, "folder", cascade.TypeOptions{Policy: ownerPolicy})
	mustDefine(t, g, "folder.ingest", ownsFolder)
	folder := saved("folder", "1", owner.ID)

	if !allows(t, g, owner, "folder.ingest", folder) || allows(t, g, other, "folder.ingest", folder) {
		t.Error("folder.ingest")
	}
}

// "still denies a custom ability that no Gate::define declares"
func TestUndefinedCustomAbilityIsRefused(t *testing.T) {
	g := cascade.NewGate(nil)
	mustRegister(t, g, "folder", cascade.TypeOptions{Policy: ownerPolicy})
	folder := saved("folder", "1", owner.ID)

	for _, a := range []cascade.Ability{"publish-folder", "folder.publish"} {
		if allows(t, g, owner, a, folder) || allows(t, g, other, a, folder) {
			t.Errorf("%s should be refused to everyone, the owner included", a)
		}
	}
}

// "keeps a literal override on a STANDARD ability winning over a same-named Gate::define"
func TestOverrideWinsOverSameNamedDefinition(t *testing.T) {
	g := cascade.NewGate(nil)
	mustRegister(t, g, "note", cascade.TypeOptions{Policy: ownerPolicy, Overrides: map[cascade.Ability]bool{cascade.Update: false}})
	mustDefine(t, g, cascade.Update, func(context.Context, cascade.Request) (cascade.Decision, error) { return cascade.Allow, nil })
	note := saved("note", "1", owner.ID)

	if allows(t, g, owner, cascade.Update, note) || allows(t, g, other, cascade.Update, note) {
		t.Error("the override must answer update")
	}
}

// "keeps the base cascade answering an unnamed STANDARD ability over a same-named Gate::define"
func TestPolicyWinsOverSameNamedDefinition(t *testing.T) {
	g := cascade.NewGate(nil)
	mustRegister(t, g, "folder", cascade.TypeOptions{Policy: ownerPolicy})
	mustDefine(t, g, cascade.View, func(context.Context, cascade.Request) (cascade.Decision, error) { return cascade.Allow, nil })
	folder := saved("folder", "1", owner.ID)

	if !allows(t, g, owner, cascade.View, folder) || allows(t, g, other, cascade.View, folder) {
		t.Error("the policy must answer view")
	}
}

// A standard ability on a subject of no registered type goes to its definition.
func TestStandardAbilityOnUnregisteredTypeReachesTheDefinition(t *testing.T) {
	g := cascade.NewGate(nil)
	mustDefine(t, g, cascade.View, ownsFolder)
	folder := saved("folder", "1", owner.ID)

	if !allows(t, g, owner, cascade.View, folder) || allows(t, g, other, cascade.View, folder) {
		t.Error("view should reach its definition")
	}
	if allows(t, g, owner, cascade.Update, folder) {
		t.Error("an undefined ability on an unregistered type should be refused")
	}
}

// --- Hooks, decisions and errors.

func TestBeforeHooksAllowRefuseOrAbstain(t *testing.T) {
	g := cascade.NewGate(nil)
	mustRegister(t, g, "folder", cascade.TypeOptions{Policy: ownerPolicy})
	root, suspended := user("root"), user("suspended")
	var calls []string
	g.Before(func(_ context.Context, req cascade.Request) (cascade.Decision, error) {
		calls = append(calls, "first")
		if req.Principal != nil && req.Principal.ID == suspended.ID {
			return cascade.Forbid, nil
		}
		return cascade.Abstain, nil
	})
	g.Before(func(_ context.Context, req cascade.Request) (cascade.Decision, error) {
		calls = append(calls, "second")
		if req.Principal != nil && req.Principal.ID == root.ID {
			return cascade.Allow, nil
		}
		return cascade.Abstain, nil
	})
	folder := saved("folder", "1", suspended.ID)

	if !allows(t, g, root, cascade.Update, folder) || !allows(t, g, root, "anything-undefined", nil) {
		t.Error("a hook that allows decides, ahead of policy and definitions")
	}
	if allows(t, g, suspended, cascade.View, folder) {
		t.Error("a hook that refuses decides, even over ownership")
	}
	calls = nil
	if !allows(t, g, owner, cascade.View, saved("folder", "2", owner.ID)) {
		t.Error("abstaining hooks fall through to the policy")
	}
	if strings.Join(calls, ",") != "first,second" {
		t.Errorf("hooks ran %v, want first,second", calls)
	}
}

func TestFirstDecidingHookWins(t *testing.T) {
	g := cascade.NewGate(nil)
	g.Before(func(context.Context, cascade.Request) (cascade.Decision, error) { return cascade.Forbid, nil })
	g.Before(func(context.Context, cascade.Request) (cascade.Decision, error) { return cascade.Allow, nil })
	if allows(t, g, owner, "anything", nil) {
		t.Error("the first non-abstaining hook must decide")
	}
}

func TestErrorsComeBackAsErrorsNotDecisions(t *testing.T) {
	boom := errors.New("store down")
	failing := func(context.Context, cascade.Request) (cascade.Decision, error) { return cascade.Allow, boom }
	folder := saved("folder", "1", owner.ID)

	hooked := cascade.NewGate(nil)
	hooked.Before(failing)

	defined := cascade.NewGate(nil)
	mustDefine(t, defined, "publish", failing)

	policed := cascade.NewGate(nil)
	mustRegister(t, policed, "folder", cascade.TypeOptions{Policy: cascade.PolicyFunc(failing)})

	permitted := cascade.NewGate(cascade.PermitsFunc(func(context.Context, cascade.Ref, string, bool, string) (bool, error) {
		return true, boom
	}))
	mustRegister(t, permitted, "folder", cascade.TypeOptions{Policy: ownerPolicy})

	for name, c := range map[string]struct {
		g *cascade.Gate
		a cascade.Ability
	}{
		"hook": {hooked, cascade.View}, "definition": {defined, "publish"},
		"policy": {policed, cascade.View}, "permits": {permitted, cascade.View},
	} {
		d, err := c.g.Check(context.Background(), owner, c.a, folder)
		if !errors.Is(err, boom) {
			t.Errorf("%s: err = %v, want the failure", name, err)
		}
		if d.Allowed() {
			t.Errorf("%s: a failed check must not allow", name)
		}
		if ok, err := c.g.Allows(context.Background(), owner, c.a, folder); ok || !errors.Is(err, boom) {
			t.Errorf("%s: Allows = %v, %v", name, ok, err)
		}
	}
}

func TestRefusalIsForbidOrNotFoundPerType(t *testing.T) {
	g := cascade.NewGate(nil)
	mustRegister(t, g, "case", cascade.TypeOptions{Policy: ownerPolicy, HideNotFound: true})
	mustRegister(t, g, "note", cascade.TypeOptions{Policy: ownerPolicy})
	ctx := context.Background()

	if d, _ := g.Check(ctx, other, cascade.View, saved("case", "1", owner.ID)); d != cascade.NotFound || !d.HidesExistence() {
		t.Errorf("case: got %s, want not-found", d)
	}
	if d, _ := g.Check(ctx, other, cascade.View, saved("note", "1", owner.ID)); d != cascade.Forbid {
		t.Errorf("note: got %s, want forbid", d)
	}
	if d, _ := g.Check(ctx, owner, cascade.View, saved("case", "1", owner.ID)); d != cascade.Allow {
		t.Errorf("owner: got %s, want allow", d)
	}
	if d, _ := g.Check(ctx, owner, "undefined", nil); d != cascade.Forbid {
		t.Errorf("unanswered: got %s, want forbid", d)
	}
}

func TestAbstainFromAPolicyOrDefinitionIsARefusal(t *testing.T) {
	abstain := func(context.Context, cascade.Request) (cascade.Decision, error) { return cascade.Abstain, nil }
	g := cascade.NewGate(nil)
	mustRegister(t, g, "folder", cascade.TypeOptions{Policy: cascade.PolicyFunc(abstain)})
	mustDefine(t, g, "publish", abstain)
	folder := saved("folder", "1", owner.ID)

	for _, a := range []cascade.Ability{cascade.View, "publish"} {
		if d, err := g.Check(context.Background(), owner, a, folder); err != nil || d != cascade.Forbid {
			t.Errorf("%s: got %s, %v", a, d, err)
		}
	}
}

// --- The Permits seam.

func TestHoldsAsksPermitsForThePrincipalInTheTeam(t *testing.T) {
	g := cascade.NewGate(grants{
		"a": {"1": {"folder.update"}},
		"":  {"2": {"folder.update"}},
	})
	mustRegister(t, g, "folder", cascade.TypeOptions{Policy: ownerPolicy})
	folder := saved("folder", "9", "nobody")
	inA := cascade.WithTeam(context.Background(), "a")
	inB := cascade.WithTeam(context.Background(), "b")

	check := func(ctx context.Context, p *cascade.Ref) bool {
		ok, err := g.Allows(ctx, p, cascade.Update, folder)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if !check(inA, owner) || check(inB, owner) || check(context.Background(), owner) {
		t.Error("a permission held in team a counts in team a only")
	}
	if !check(context.Background(), other) || check(inA, other) {
		t.Error("a permission held in no team counts in no team only")
	}
	if check(inA, nil) {
		t.Error("a guest holds nothing")
	}
}

func TestNoPermitsMeansNoPermissionIsHeld(t *testing.T) {
	g := cascade.NewGate(nil)
	var held, asked bool
	mustDefine(t, g, "probe", func(ctx context.Context, req cascade.Request) (cascade.Decision, error) {
		ok, err := req.Holds(ctx, "anything")
		held, asked = ok, true
		return cascade.Decide(ok), err
	})
	if allows(t, g, owner, "probe", nil) || !asked || held {
		t.Error("with no Permits, Holds must answer false")
	}
}
