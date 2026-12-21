package cascade_test

import (
	"context"
	"testing"

	cascade "github.com/stephenr85/go-permission-cascade"
)

// New in Go, no PHP counterpart: a record's own team overrides the context team.

func TestTeamForPrefersTheRecordsOwnTeam(t *testing.T) {
	ctx := cascade.WithTeam(context.Background(), "b")
	rec := teamed{record{typ: "doc", key: "1", team: "a", hasTeam: true, saved: true}}

	if id, ok := cascade.TeamFor(ctx, rec); !ok || id != "a" {
		t.Errorf("got %q %v, want the record's team a", id, ok)
	}
}

func TestTeamForFallsBackToTheContext(t *testing.T) {
	ctx := cascade.WithTeam(context.Background(), "b")
	teamless := teamed{record{typ: "doc", key: "1", saved: true}}

	for name, subject := range map[string]any{
		"plain record":               saved("doc", "1", ""),
		"teamed record with no team": teamless,
		"type":                       cascade.Type("doc"),
		"nil":                        nil,
	} {
		if id, ok := cascade.TeamFor(ctx, subject); !ok || id != "b" {
			t.Errorf("%s: got %q %v, want the context team b", name, id, ok)
		}
	}
}

func TestTeamForWithNeitherIsNone(t *testing.T) {
	if id, ok := cascade.TeamFor(context.Background(), saved("doc", "1", "")); ok || id != "" {
		t.Errorf("got %q %v, want none", id, ok)
	}
}

func TestARecordsOwnTeamDecidesWhichPermissionsCount(t *testing.T) {
	g := cascade.NewGate(grants{"b": {"1": {"doc.update"}}})
	if err := g.Register(cascade.Type("doc"), cascade.TypeOptions{Policy: ownerPolicy}); err != nil {
		t.Fatal(err)
	}
	inB := cascade.WithTeam(context.Background(), "b")
	inA := teamed{record{typ: "doc", key: "1", owner: "nobody", team: "a", hasTeam: true, saved: true}}
	inBRec := teamed{record{typ: "doc", key: "2", owner: "nobody", team: "b", hasTeam: true, saved: true}}

	if ok, err := g.Allows(inB, owner, cascade.Update, inA); err != nil || ok {
		t.Errorf("a right held in team b must not reach team a's record: %v %v", ok, err)
	}
	if ok, err := g.Allows(context.Background(), owner, cascade.Update, inBRec); err != nil || !ok {
		t.Errorf("team b's record is checked in team b even with no context team: %v %v", ok, err)
	}
}
