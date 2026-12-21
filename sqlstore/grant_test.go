package sqlstore_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	cascade "github.com/stephenr85/go-permission-cascade"
	"github.com/stephenr85/go-permission-cascade/internal/testdb"
	"github.com/stephenr85/go-permission-cascade/sqlstore"
)

var (
	doc    = cascade.Ref{Type: "doc", ID: "1"}
	folder = cascade.Ref{Type: "folder", ID: "1"}
)

func grantsFor(t *testing.T, s *sqlstore.Store, p cascade.Ref, team string, chain ...cascade.Ref) []cascade.Grant {
	t.Helper()
	got, err := s.GrantsFor(context.Background(), p, team, team != "", chain)
	must(t, err)
	return got
}

func TestGrantsAreStoredOnceAndRemoved(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		s, _, _ := newStore(t, b, sqlstore.Config{})
		ctx := context.Background()
		for range 2 {
			must(t, s.Grant(ctx, doc, alice, cascade.GrantView, cascade.EffectAllow))
		}
		must(t, s.Grant(ctx, doc, alice, cascade.GrantManage, cascade.EffectDeny))
		must(t, s.Grant(ctx, folder, alice, cascade.GrantView, cascade.EffectAllow))
		must(t, s.Grant(ctx, doc, bob, cascade.GrantManage, cascade.EffectAllow))

		got := grantsFor(t, s, alice, "1", doc, folder)
		want := []cascade.Grant{
			{On: doc, Ability: cascade.GrantView, Effect: cascade.EffectAllow},
			{On: doc, Ability: cascade.GrantManage, Effect: cascade.EffectDeny},
			{On: folder, Ability: cascade.GrantView, Effect: cascade.EffectAllow},
		}
		if len(got) != len(want) {
			t.Fatalf("got %v", got)
		}
		for _, g := range want {
			if !slices.Contains(got, g) {
				t.Errorf("missing %v in %v", g, got)
			}
		}
		if got := grantsFor(t, s, alice, "1", folder); len(got) != 1 {
			t.Errorf("only the chain's records: %v", got)
		}
		if got := grantsFor(t, s, alice, "1"); got != nil {
			t.Errorf("empty chain: %v", got)
		}

		must(t, s.RemoveGrant(ctx, doc, alice, cascade.GrantManage, cascade.EffectDeny))
		if got := grantsFor(t, s, alice, "1", doc); len(got) != 1 || got[0].Effect != cascade.EffectAllow {
			t.Errorf("after remove: %v", got)
		}
	})
}

func TestGrantRefusesBadInput(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		s, _, _ := newStore(t, b, sqlstore.Config{})
		ctx := context.Background()
		for name, err := range map[string]error{
			"no key":       s.Grant(ctx, cascade.Ref{Type: "doc"}, alice, cascade.GrantView, cascade.EffectAllow),
			"bad ability":  s.Grant(ctx, doc, alice, "edit", cascade.EffectAllow),
			"bad effect":   s.Grant(ctx, doc, alice, cascade.GrantView, "maybe"),
			"role grantee": s.Grant(ctx, doc, cascade.Ref{Type: sqlstore.RoleGrantee, ID: "1"}, cascade.GrantView, cascade.EffectAllow),
			"role bad":     s.GrantRole(ctx, doc, "", "editor", "edit", cascade.EffectAllow),
		} {
			if err == nil {
				t.Errorf("%s: no error", name)
			}
		}
		if err := s.GrantRole(ctx, doc, "1", "absent", cascade.GrantView, cascade.EffectAllow); !errors.Is(err, sqlstore.ErrNotFound) {
			t.Errorf("unknown role: %v", err)
		}
		if err := s.RemoveRoleGrant(ctx, doc, "1", "absent", cascade.GrantView, cascade.EffectAllow); !errors.Is(err, sqlstore.ErrNotFound) {
			t.Errorf("unknown role on remove: %v", err)
		}
	})
}

func TestRoleGrantsFollowTheTeamTheRoleIsHeldIn(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		s, _, _ := newStore(t, b, sqlstore.Config{})
		ctx := context.Background()
		must(t, s.CreateRole(ctx, "", "reader"))
		must(t, s.CreateRole(ctx, "1", "editor"))
		must(t, s.AssignRole(ctx, alice, "", "reader")) // held in every team
		must(t, s.AssignRole(ctx, bob, "1", "editor"))
		must(t, s.GrantRole(ctx, doc, "", "reader", cascade.GrantView, cascade.EffectAllow))
		must(t, s.GrantRole(ctx, doc, "1", "editor", cascade.GrantManage, cascade.EffectAllow))

		if got := grantsFor(t, s, alice, "2", doc); len(got) != 1 || got[0].Ability != cascade.GrantView {
			t.Errorf("global role: %v", got)
		}
		if got := grantsFor(t, s, bob, "1", doc); len(got) != 1 || got[0].Ability != cascade.GrantManage {
			t.Errorf("team role in its team: %v", got)
		}
		if got := grantsFor(t, s, bob, "2", doc); len(got) != 0 {
			t.Errorf("team role in another team: %v", got)
		}
		// A role id never matches a principal whose type is not the role grantee type.
		if got := grantsFor(t, s, cascade.Ref{Type: "user", ID: "1"}, "", folder); len(got) != 0 {
			t.Errorf("unrelated record: %v", got)
		}
	})
}
