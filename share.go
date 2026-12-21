package cascade

import "context"

// Visible is a record that carries a reach tier: CascadeTier returns its own tier, "" meaning it
// inherits its container's. Its effective tier is its own, else that of its nearest [Contained]
// container that is Visible and has one, else "". The cascade hands the effective tier to the
// [ReachResolver]; a record that is not Visible has no tier step. A type whose records are Visible
// has inherent stewardship unless its options say otherwise.
type Visible interface {
	CascadeTier() string
}

// Contained is a record inside other records, such as an item in a folder. CascadeContainers returns
// the containing records nearest first, without the record itself. Grants on a container reach the
// records inside it, and a record with no owner of its own takes its steward from the nearest
// container that has one. It is asked only for a persisted record; a container that is not persisted
// is skipped. An error is a failure, never a refusal.
type Contained interface {
	CascadeContainers(ctx context.Context) ([]Record, error)
}

// Stewardship says whether a record's owner is an inherent steward of it: one who may do every
// standard ability to it with no permission at all, and whom no deny grant can refuse.
type Stewardship uint8

const (
	// StewardshipAuto, the default, makes the owner a steward of a record that is [Visible], and
	// not of any other.
	StewardshipAuto Stewardship = iota
	// StewardshipOn makes the owner a steward of every record of the type.
	StewardshipOn
	// StewardshipOff makes no one a steward: an owner needs {type}.own.{action}.
	StewardshipOff
)

// GrantAbility is what a grant gives or takes away. [Manage] includes [View].
type GrantAbility string

const (
	// GrantView covers viewing a record.
	GrantView GrantAbility = "view"
	// GrantManage covers every standard ability on a record, viewing included.
	GrantManage GrantAbility = "manage"
)

// Effect is whether a grant allows or denies.
type Effect string

const (
	// EffectAllow gives the grant's ability and every ability below it.
	EffectAllow Effect = "allow"
	// EffectDeny refuses the grant's ability and every ability above it.
	EffectDeny Effect = "deny"
)

// Grant is an explicit grant on a record, to a principal or to a role it holds.
type Grant struct {
	// On is the record the grant is on: its type and key.
	On      Ref
	Ability GrantAbility
	Effect  Effect
}

// GrantSource finds the grants that apply to a principal. A store implements it.
type GrantSource interface {
	// GrantsFor returns every grant on the records in chain whose grantee is principal or a role
	// principal holds in the team (none when hasTeam is false: roles held in no team only). The
	// order of the result is not significant. An error is a failure, never a refusal.
	GrantsFor(ctx context.Context, principal Ref, team string, hasTeam bool, chain []Ref) ([]Grant, error)
}

// GateOption configures a [Gate].
type GateOption func(*Gate)

// UseGrants makes the cascade consult src for explicit grants. Without it, the grant step is inert:
// stewards still resolve, and no grant allows or denies.
func UseGrants(src GrantSource) GateOption {
	return func(g *Gate) { g.grants = src }
}

func rank(a GrantAbility) int {
	if a == GrantManage {
		return 1
	}
	return 0
}

// grantFor is the grant ability an action asks for: view for view, manage for every other action.
func grantFor(action string) GrantAbility {
	if action == ActionView {
		return GrantView
	}
	return GrantManage
}

// grantResult is what the grants decide: nothing, allow or deny.
type grantResult uint8

const (
	grantNone grantResult = iota
	grantAllow
	grantDeny
)

// resolveGrants walks chain nearest first. The first level with a grant covering need decides: a
// deny there refuses, else an allow allows. With no such level the grants decide nothing. An allow
// covers its rank and below; a deny its rank and above.
func resolveGrants(chain []Ref, grants []Grant, need GrantAbility) grantResult {
	for _, level := range chain {
		allowed := false
		for _, g := range grants {
			if g.On != level {
				continue
			}
			switch g.Effect {
			case EffectDeny:
				if rank(g.Ability) <= rank(need) {
					return grantDeny
				}
			case EffectAllow:
				if rank(g.Ability) >= rank(need) {
					allowed = true
				}
			}
		}
		if allowed {
			return grantAllow
		}
	}
	return grantNone
}
