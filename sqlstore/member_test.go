package sqlstore_test

import (
	"context"
	"testing"

	"github.com/stephenr85/go-permission-cascade/internal/testdb"
	"github.com/stephenr85/go-permission-cascade/sqlstore"
)

func TestIsMemberCountsOnlyRolesAssignedInTheTeam(t *testing.T) {
	testdb.Each(t, func(t *testing.T, b testdb.Backend) {
		for _, cfg := range []sqlstore.Config{{}, {TeamColumn: "org_id"}} {
			s, _, _ := newStore(t, b, cfg)
			ctx := context.Background()
			must(t, s.CreateRole(ctx, "", "member"))
			must(t, s.AssignRole(ctx, alice, "1", "member"))
			must(t, s.AssignRole(ctx, bob, "", "member"))
			for _, c := range []struct {
				name string
				team string
				want bool
			}{{"alice", "1", true}, {"alice", "2", false}, {"alice", "", false}, {"bob", "1", false}, {"bob", "", false}} {
				p := alice
				if c.name == "bob" {
					p = bob
				}
				got, err := s.IsMember(ctx, p, c.team)
				if err != nil || got != c.want {
					t.Errorf("%s in %q: got %v %v", c.name, c.team, got, err)
				}
			}
			must(t, s.RemoveFromTeam(ctx, alice, "1"))
			if got, _ := s.IsMember(ctx, alice, "1"); got {
				t.Error("after RemoveFromTeam")
			}
		}
	})
}
