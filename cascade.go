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
//  4. shared: grants, stewardship and reach (not yet wired: refuses).
//
// A subject that is not a persisted record (a [Type], or a record that is not saved) is judged by
// rung 1 alone, so a prototype can never borrow an owner or an instance permission. A guest skips
// rungs 1 to 3.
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
	if r, ok := req.Subject.(Record); ok && r.Persisted() && r.CascadeKey() != "" {
		rec = r
	}

	if req.Principal == nil {
		if rec == nil {
			return Forbid, nil
		}
		return p.shared(ctx, req, rec, action)
	}

	// Rung 1: class.
	if ok, err := req.Holds(ctx, Name(typ, action)); err != nil || ok {
		return Decide(ok), err
	}
	if rec == nil {
		return Forbid, nil
	}
	// Rung 2: instance.
	if ok, err := req.Holds(ctx, Name(rec, action)); err != nil || ok {
		return Decide(ok), err
	}
	// Rung 3: owner, with {type}.own.{action}. The permission is asked first, so a principal
	// without it never makes the record read its owners.
	if ok, err := req.Holds(ctx, Name(typ, QualifierOwn, action)); err != nil {
		return Forbid, err
	} else if ok {
		owns, err := ownedBy(ctx, rec, *req.Principal)
		if err != nil || owns {
			return Decide(owns), err
		}
	}
	return p.shared(ctx, req, rec, action)
}

// shared is rung 4: inherent stewardship, explicit grants and the reach tier. It refuses until they
// are wired.
func (p cascadePolicy) shared(context.Context, Request, Record, string) (Decision, error) {
	return Forbid, nil
}

func anyHeld(ctx context.Context, req Request, names ...string) (Decision, error) {
	for _, n := range names {
		if ok, err := req.Holds(ctx, n); err != nil || ok {
			return Decide(ok), err
		}
	}
	return Forbid, nil
}

// ownedBy reports whether principal is one of rec's owners. A record that is not [Owned] has none.
func ownedBy(ctx context.Context, rec Record, principal Ref) (bool, error) {
	o, ok := rec.(Owned)
	if !ok {
		return false, nil
	}
	owners, err := o.CascadeOwners(ctx)
	if err != nil {
		return false, err
	}
	for _, owner := range owners {
		if owner == principal {
			return true, nil
		}
	}
	return false, nil
}
