package cascade

import "context"

// NewCascade returns the cascade policy for a type registered with opts. It is the policy a
// [Gate] uses for a type registered with no Policy of its own, and a host's own policy may wrap it
// and fall back to it.
//
// For [ViewAny] it asks {type}.view or {type}.own.view, and for [Create] {type}.create; neither
// touches a record, and a guest gets neither. For the other standard abilities on a persisted
// [Record], the first rung that matches allows:
//
//  1. class: the principal holds {type}.{action} in the check's team;
//  2. instance: it holds {type}.{key}.{action};
//  3. owner: it holds {type}.own.{action} and is one of the record's owners ([Owned]);
//  4. shared:
//     (a) the principal is the record's inherent steward (see [Stewardship]): an owner of the
//     record, or, when the record has no owner of its own, of its nearest container ([Contained])
//     that has one;
//     (b) the nearest explicit grant ([GrantSource]), walking the record then its containers: the
//     first level with a grant covering the ability decides, a deny there refusing and an allow
//     allowing. [View] asks for a view grant; every other ability for manage;
//     (c) when no grant decided, the record's effective reach tier (see [Visible]), handed to the
//     [ReachResolver]. A record that is not Visible has no tier step.
//
// Rung 4 is additive: a deny there refuses rung 4 alone, the tier included, so it never refuses a
// principal that rungs 1 to 3 or a steward allow.
//
// A subject that is not a persisted record (a [Type], or a record that is not saved) is judged by
// rung 1 alone, so a prototype can never borrow an owner, an instance permission, a grant or a
// tier; a guest, who holds no permission, is refused it. A guest skips rungs 1 to 3 and 4(a) and
// (b), and reaches only the tier of a persisted record.
func NewCascade(opts TypeOptions) Policy {
	return cascadePolicy{opts: opts}
}

type cascadePolicy struct {
	opts TypeOptions
}

func (p cascadePolicy) Decide(ctx context.Context, req Request) (Decision, error) {
	t, ok := req.Subject.(Typed)
	action := req.Ability.Action()
	if !ok || action == "" {
		return Forbid, nil
	}
	typ := Type(t.CascadeType())

	switch req.Ability {
	case ViewAny:
		return anyHeld(ctx, req, Name(typ, ActionView), Name(typ, QualifierOwn, ActionView))
	case Create:
		return anyHeld(ctx, req, Name(typ, ActionCreate))
	}

	var rec Record
	if r, ok := req.Subject.(Record); ok && persisted(r) {
		rec = r
	}
	if rec == nil {
		// Rung 1 alone.
		return anyHeld(ctx, req, Name(typ, action))
	}
	c := &chain{rec: rec}

	if req.Principal != nil {
		// Rung 1: class. Rung 2: instance.
		if ok, err := req.Holds(ctx, Name(typ, action)); err != nil || ok {
			return Decide(ok), err
		}
		if ok, err := req.Holds(ctx, Name(rec, action)); err != nil || ok {
			return Decide(ok), err
		}
		// Rung 3: owner, with {type}.own.{action}. The permission is asked first, so a principal
		// without it never makes the record read its owners.
		if ok, err := req.Holds(ctx, Name(typ, QualifierOwn, action)); err != nil {
			return Forbid, err
		} else if ok {
			owners, err := c.owners(ctx)
			if err != nil || has(owners, *req.Principal) {
				return Decide(err == nil), err
			}
		}
	}
	return p.shared(ctx, req, c, action)
}

// shared is rung 4.
func (p cascadePolicy) shared(ctx context.Context, req Request, c *chain, action string) (Decision, error) {
	if req.Principal == nil {
		return p.reach(ctx, req, c, action)
	}
	// (a) the inherent steward.
	if p.stewardship(c.rec) {
		steward, err := c.stewards(ctx)
		if err != nil || has(steward, *req.Principal) {
			return Decide(err == nil), err
		}
	}
	// (b) the nearest grant.
	if req.grants != nil {
		levels, err := c.levels(ctx)
		if err != nil {
			return Forbid, err
		}
		grants, err := req.grants.GrantsFor(ctx, *req.Principal, req.Team, req.HasTeam, levels)
		if err != nil {
			return Forbid, err
		}
		switch resolveGrants(levels, grants, grantFor(action)) {
		case grantAllow:
			return Allow, nil
		case grantDeny:
			return Forbid, nil
		}
	}
	return p.reach(ctx, req, c, action)
}

// reach is rung 4(c), the reach tier.
func (p cascadePolicy) reach(ctx context.Context, req Request, c *chain, action string) (Decision, error) {
	if req.reach == nil {
		return Forbid, nil
	}
	tier, visible, err := c.tier(ctx)
	if err != nil || !visible {
		return Forbid, err
	}
	ok, err := req.reach.Grants(ctx, tier, grantFor(action), req.Principal, c.rec)
	if err != nil {
		return Forbid, err
	}
	return Decide(ok), nil
}

func (p cascadePolicy) stewardship(rec Record) bool {
	switch p.opts.Stewardship {
	case StewardshipOn:
		return true
	case StewardshipOff:
		return false
	}
	_, visible := rec.(Visible)
	return visible
}

// chain reads a record's owners and containers at most once per check.
type chain struct {
	rec Record

	ownersRead bool
	own        []Ref

	containersRead bool
	containers     []Record
}

func (c *chain) owners(ctx context.Context) ([]Ref, error) {
	if !c.ownersRead {
		owners, err := ownersOf(ctx, c.rec)
		if err != nil {
			return nil, err
		}
		c.own, c.ownersRead = owners, true
	}
	return c.own, nil
}

// containersOf returns the record's persisted containers, nearest first.
func (c *chain) containersOf(ctx context.Context) ([]Record, error) {
	if !c.containersRead {
		if in, ok := c.rec.(Contained); ok {
			all, err := in.CascadeContainers(ctx)
			if err != nil {
				return nil, err
			}
			for _, r := range all {
				if r != nil && persisted(r) {
					c.containers = append(c.containers, r)
				}
			}
		}
		c.containersRead = true
	}
	return c.containers, nil
}

// stewards returns the record's owners or, when it has none, the owners of its nearest container
// that has any.
func (c *chain) stewards(ctx context.Context) ([]Ref, error) {
	owners, err := c.owners(ctx)
	if err != nil || len(owners) > 0 {
		return owners, err
	}
	containers, err := c.containersOf(ctx)
	if err != nil {
		return nil, err
	}
	for _, r := range containers {
		owners, err := ownersOf(ctx, r)
		if err != nil || len(owners) > 0 {
			return owners, err
		}
	}
	return nil, nil
}

// tier returns the record's effective tier: its own, else that of its nearest Visible container
// that has one. visible is false when the record is not [Visible].
func (c *chain) tier(ctx context.Context) (tier string, visible bool, err error) {
	v, ok := c.rec.(Visible)
	if !ok {
		return "", false, nil
	}
	if t := v.CascadeTier(); t != "" {
		return t, true, nil
	}
	containers, err := c.containersOf(ctx)
	if err != nil {
		return "", true, err
	}
	for _, r := range containers {
		if v, ok := r.(Visible); ok {
			if t := v.CascadeTier(); t != "" {
				return t, true, nil
			}
		}
	}
	return "", true, nil
}

// levels returns the record then its containers, as grant subjects.
func (c *chain) levels(ctx context.Context) ([]Ref, error) {
	containers, err := c.containersOf(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]Ref, 0, 1+len(containers))
	for _, r := range append([]Record{c.rec}, containers...) {
		out = append(out, Ref{Type: r.CascadeType(), ID: r.CascadeKey()})
	}
	return out, nil
}

func persisted(r Record) bool {
	return r.Persisted() && r.CascadeKey() != ""
}

// ownersOf returns rec's owners; a record that is not [Owned] has none.
func ownersOf(ctx context.Context, rec Record) ([]Ref, error) {
	o, ok := rec.(Owned)
	if !ok {
		return nil, nil
	}
	return o.CascadeOwners(ctx)
}

func has(refs []Ref, r Ref) bool {
	for _, x := range refs {
		if x == r {
			return true
		}
	}
	return false
}

func anyHeld(ctx context.Context, req Request, names ...string) (Decision, error) {
	for _, n := range names {
		if ok, err := req.Holds(ctx, n); err != nil || ok {
			return Decide(ok), err
		}
	}
	return Forbid, nil
}
