package cascade

import "context"

// The tiers the default resolver gives meaning to. A host may define others with its own
// [ReachResolver]; to the default one, every other tier (including "" and [TierPrivate]) opens
// nothing.
const (
	// TierPrivate opens a record to its stewards and its grants only.
	TierPrivate = "private"
	// TierTenant lets every member of the record's team view it.
	TierTenant = "tenant"
	// TierPlatform lets every signed-in principal view it, and manage it with the platform
	// permission (see [DefaultReach]).
	TierPlatform = "platform"
)

// DefaultPlatformManage is the permission [DefaultReach] asks for managing a [TierPlatform] record
// when its PlatformManage is empty.
const DefaultPlatformManage = "platform.manage"

// ReachResolver gives reach tiers their meaning. The cascade asks it last, after the steward and
// the grants, so it can only ever add access.
type ReachResolver interface {
	// Grants reports whether tier opens ability (view or manage) on rec to viewer, a nil viewer
	// being a guest. tier is rec's effective tier, "" when neither rec nor a container has one. An
	// error is a failure, never a refusal.
	Grants(ctx context.Context, tier string, ability GrantAbility, viewer *Ref, rec Record) (bool, error)
	// ListableTiers returns the tiers whose records viewer may find in a listing. A tier that
	// Grants opens but that is left out here is reachable by its link only.
	ListableTiers(ctx context.Context, viewer *Ref) ([]string, error)
}

// TeamMembership says whether a principal is a member of a team. A store implements it.
type TeamMembership interface {
	// IsMember reports whether principal holds any role assigned in team itself; a role held in no
	// team does not make it a member of every team. An error is a failure, never a refusal.
	IsMember(ctx context.Context, principal Ref, team string) (bool, error)
}

// DefaultReach is the reach resolver a [Gate] uses unless [UseReach] or a type's
// [TypeOptions].Reach names another.
//
//   - [TierTenant] lets a member of the record's team view it (see [TeamMembership]); a record
//     with no team of its own ([Teamed]) opens to every signed-in principal.
//   - [TierPlatform] lets every signed-in principal view the record, and manage it when it holds
//     the PlatformManage permission in the check's team.
//   - Every other tier, and any guest, gets nothing.
//
// A gate made with no [UseReach] uses a DefaultReach on its own Permits, which is also its
// TeamMembership when it implements one.
type DefaultReach struct {
	// Permits answers whether a principal holds PlatformManage. With none, no one does.
	Permits Permits
	// Members answers tenant membership. With none, a tenant record that has a team opens to no
	// one.
	Members TeamMembership
	// PlatformManage is the permission that manages a platform record; empty means
	// [DefaultPlatformManage].
	PlatformManage string
}

// Grants implements [ReachResolver].
func (d *DefaultReach) Grants(ctx context.Context, tier string, ability GrantAbility, viewer *Ref, rec Record) (bool, error) {
	if viewer == nil {
		return false, nil
	}
	switch tier {
	case TierPlatform:
		if ability == GrantView {
			return true, nil
		}
		if d.Permits == nil {
			return false, nil
		}
		name := d.PlatformManage
		if name == "" {
			name = DefaultPlatformManage
		}
		team, hasTeam := TeamFor(ctx, rec)
		return d.Permits.Permits(ctx, *viewer, team, hasTeam, name)
	case TierTenant:
		if ability != GrantView {
			return false, nil
		}
		team, ok := recordTeam(rec)
		if !ok {
			return true, nil
		}
		if d.Members == nil {
			return false, nil
		}
		return d.Members.IsMember(ctx, *viewer, team)
	}
	return false, nil
}

// ListableTiers implements [ReachResolver]: tenant and platform for a signed-in viewer, none for a
// guest.
func (d *DefaultReach) ListableTiers(_ context.Context, viewer *Ref) ([]string, error) {
	if viewer == nil {
		return nil, nil
	}
	return []string{TierTenant, TierPlatform}, nil
}

// UseReach makes r the gate's reach resolver, for every type whose options name none.
func UseReach(r ReachResolver) GateOption {
	return func(g *Gate) { g.reach = r }
}

func defaultReach(permits Permits) *DefaultReach {
	d := &DefaultReach{Permits: permits}
	if m, ok := permits.(TeamMembership); ok {
		d.Members = m
	}
	return d
}

// recordTeam is the record's own team, never the context's.
func recordTeam(rec Record) (string, bool) {
	if t, ok := rec.(Teamed); ok {
		return t.CascadeTeam()
	}
	return "", false
}

var _ ReachResolver = (*DefaultReach)(nil)
