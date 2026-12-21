package cascade

import (
	"context"
	"errors"
	"fmt"
	"sync"
)

// Ability is the name of something a principal asks to do.
type Ability string

// The seven standard abilities. A registered type's policy answers these; every other ability name
// goes to its definition.
const (
	ViewAny     Ability = "viewAny"
	View        Ability = "view"
	Create      Ability = "create"
	Update      Ability = "update"
	Delete      Ability = "delete"
	Restore     Ability = "restore"
	ForceDelete Ability = "forceDelete"
)

// StandardAbilities lists the seven standard abilities in their conventional order.
func StandardAbilities() []Ability {
	return []Ability{ViewAny, View, Create, Update, Delete, Restore, ForceDelete}
}

// IsStandard reports whether a is one of the seven standard abilities.
func (a Ability) IsStandard() bool {
	_, ok := actions[a]
	return ok
}

// Action returns the permission action a standard ability asks for (viewAny asks view, forceDelete
// asks force-delete), and "" for any other ability.
func (a Ability) Action() string { return actions[a] }

var actions = map[Ability]string{
	ViewAny:     ActionView,
	View:        ActionView,
	Create:      ActionCreate,
	Update:      ActionUpdate,
	Delete:      ActionDelete,
	Restore:     ActionRestore,
	ForceDelete: ActionForceDelete,
}

// Decision is an answer. A before hook may [Abstain]; the [Gate] never returns Abstain, only
// [Allow], [Forbid] or [NotFound].
type Decision uint8

const (
	// Abstain makes no decision: a before hook that abstains lets the check fall through. From a
	// policy or a definition it counts as a refusal.
	Abstain Decision = iota
	// Allow permits the ability.
	Allow
	// Forbid refuses, and a host answers 403.
	Forbid
	// NotFound refuses and hides that the record exists, and a host answers 404.
	NotFound
)

// Allowed reports whether d permits the ability.
func (d Decision) Allowed() bool { return d == Allow }

// HidesExistence reports whether d is a refusal that should look like a missing record.
func (d Decision) HidesExistence() bool { return d == NotFound }

func (d Decision) String() string {
	switch d {
	case Abstain:
		return "abstain"
	case Allow:
		return "allow"
	case Forbid:
		return "forbid"
	case NotFound:
		return "not-found"
	}
	return fmt.Sprintf("Decision(%d)", uint8(d))
}

// Decide turns a yes or no into [Allow] or [Forbid].
func Decide(ok bool) Decision {
	if ok {
		return Allow
	}
	return Forbid
}

// Request is one check, as a hook, a definition or a policy sees it.
type Request struct {
	// Principal is the one asking; nil is a guest.
	Principal *Ref
	// Ability is what it asks to do.
	Ability Ability
	// Subject is what it asks about: a [Record], a [Type], or nil for an ability about no record.
	Subject any
	// Team is the team the check runs in (see [TeamFor]); HasTeam is false when it runs in none.
	Team    string
	HasTeam bool

	permits Permits
	held    *heldNames
	grants  GrantSource
	reach   ReachResolver
}

// heldNames is the principal's permission names in the check's team, loaded at most once per check
// from a [PermissionLister].
type heldNames struct {
	loaded bool
	names  map[string]struct{}
}

// Holds reports whether the principal holds the permission name in the request's team. A guest
// holds nothing, and so does every principal when the gate has no [Permits]. This is the one call
// through which every rung asks about a permission. When the gate's Permits is also a
// [PermissionLister], the principal's names are loaded once per check and every later Holds in the
// same check reads them.
func (r Request) Holds(ctx context.Context, name string) (bool, error) {
	if r.Principal == nil || r.permits == nil {
		return false, nil
	}
	if lister, ok := r.permits.(PermissionLister); ok && r.held != nil {
		if !r.held.loaded {
			names, err := lister.PermissionNames(ctx, *r.Principal, r.Team, r.HasTeam)
			if err != nil {
				return false, err
			}
			r.held.names = make(map[string]struct{}, len(names))
			for _, n := range names {
				r.held.names[n] = struct{}{}
			}
			r.held.loaded = true
		}
		_, ok := r.held.names[name]
		return ok, nil
	}
	return r.permits.Permits(ctx, *r.Principal, r.Team, r.HasTeam, name)
}

// Hook runs before every check. The first hook that does not [Abstain] decides.
type Hook func(ctx context.Context, req Request) (Decision, error)

// Definition answers one named ability. [Abstain] counts as a refusal.
type Definition func(ctx context.Context, req Request) (Decision, error)

// Policy answers the seven standard abilities for one record type. [Abstain] counts as a refusal.
type Policy interface {
	Decide(ctx context.Context, req Request) (Decision, error)
}

// PolicyFunc adapts a function to [Policy].
type PolicyFunc func(ctx context.Context, req Request) (Decision, error)

// Decide calls f.
func (f PolicyFunc) Decide(ctx context.Context, req Request) (Decision, error) { return f(ctx, req) }

// TypeOptions configure a registered type.
type TypeOptions struct {
	// Policy answers the standard abilities that Overrides does not name. With no policy, the
	// cascade answers them (see [NewCascade]).
	Policy Policy
	// Overrides give literal answers for some of the seven standard abilities, ahead of Policy.
	// Naming any other ability is an error at registration.
	Overrides map[Ability]bool
	// HideNotFound makes every refusal on a subject of this type [NotFound] rather than [Forbid].
	HideNotFound bool
	// Stewardship says whether a record's owner is an inherent steward of it; by default, of a
	// [Visible] record only.
	Stewardship Stewardship
	// Reach gives this type's reach tiers their meaning; nil means the gate's (see [UseReach] and
	// [DefaultReach]).
	Reach ReachResolver
	// Listing names the columns of the type's table, so [Gate.Listing] can describe what a
	// principal may list; nil when the type is not listed.
	Listing *ListingColumns
}

// ErrRegistration is wrapped by every error [Gate.Register] and [Gate.Define] return.
var ErrRegistration = errors.New("cascade: registration")

// Gate routes a check to the hook, definition or policy that answers it.
//
// The order is: before hooks, first non-abstain wins; then, for a subject of a registered type
// asking a standard ability, the type's override, else its policy; otherwise the definition of the
// ability's name. An ability nobody answers is refused. Register types and definitions at startup;
// checks may run concurrently with each other and with registration.
type Gate struct {
	permits Permits
	grants  GrantSource
	reach   ReachResolver

	mu    sync.RWMutex
	hooks []Hook
	defs  map[Ability]Definition
	types map[string]TypeOptions
}

// NewGate returns a gate whose rungs ask permits about permissions. permits may be nil, in which
// case no principal holds any permission. Options such as [UseGrants] and [UseReach] wire the rest;
// with no [UseReach], the gate's reach resolver is a [DefaultReach] on permits.
func NewGate(permits Permits, options ...GateOption) *Gate {
	g := &Gate{permits: permits, defs: map[Ability]Definition{}, types: map[string]TypeOptions{}}
	for _, o := range options {
		o(g)
	}
	if g.reach == nil {
		g.reach = defaultReach(permits)
	}
	return g
}

// Before adds a hook run ahead of every check, after the hooks already added.
func (g *Gate) Before(h Hook) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.hooks = append(g.hooks, h)
}

// Define answers the ability name with fn. A definition is reached for any subject, except that a
// standard ability on a registered type goes to that type's policy. Defining a name twice is an
// error.
func (g *Gate) Define(name Ability, fn Definition) error {
	if name == "" || fn == nil {
		return fmt.Errorf("%w: Define needs a name and a function", ErrRegistration)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, dup := g.defs[name]; dup {
		return fmt.Errorf("%w: ability %q is already defined", ErrRegistration, name)
	}
	g.defs[name] = fn
	return nil
}

// Register makes the gate answer the seven standard abilities for records of type t through opts.
// An override naming any other ability, or registering t twice, is an error.
func (g *Gate) Register(t Typed, opts TypeOptions) error {
	name := t.CascadeType()
	if name == "" {
		return fmt.Errorf("%w: Register needs a type name", ErrRegistration)
	}
	for a := range opts.Overrides {
		if !a.IsStandard() {
			return fmt.Errorf("%w: type %q overrides %q, which is not a standard ability (%v); define a custom ability with Define",
				ErrRegistration, name, a, StandardAbilities())
		}
	}
	if opts.Stewardship > StewardshipOff {
		return fmt.Errorf("%w: type %q has an unknown stewardship %d", ErrRegistration, name, opts.Stewardship)
	}
	if opts.Listing != nil {
		cols := *opts.Listing
		if err := cols.check(); err != nil {
			return fmt.Errorf("%w: type %q: %v", ErrRegistration, name, err)
		}
		opts.Listing = &cols
	}
	overrides := make(map[Ability]bool, len(opts.Overrides))
	for a, v := range opts.Overrides {
		overrides[a] = v
	}
	opts.Overrides = overrides
	if opts.Policy == nil {
		opts.Policy = NewCascade(opts)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, dup := g.types[name]; dup {
		return fmt.Errorf("%w: type %q is already registered", ErrRegistration, name)
	}
	g.types[name] = opts
	return nil
}

// Check decides whether principal (nil for a guest) may do ability to subject. subject is a
// [Record], a [Type] for an ability about a type (such as [Create]), or nil. The error is set only
// when a hook, definition, policy or the [Permits] behind them fails; the decision is then
// [Forbid] and must not be read as an answer.
func (g *Gate) Check(ctx context.Context, principal *Ref, ability Ability, subject any) (Decision, error) {
	req := Request{Principal: principal, Ability: ability, Subject: subject, permits: g.permits, held: &heldNames{}, grants: g.grants}
	req.Team, req.HasTeam = TeamFor(ctx, subject)

	g.mu.RLock()
	hooks := g.hooks
	var opts TypeOptions
	registered := false
	if t, ok := subject.(Typed); ok {
		opts, registered = g.types[t.CascadeType()]
	}
	def := g.defs[ability]
	g.mu.RUnlock()
	req.reach = g.reach
	if opts.Reach != nil {
		req.reach = opts.Reach
	}

	d, err := g.decide(ctx, req, hooks, registered, opts, def)
	if err != nil {
		return Forbid, err
	}
	if d == Allow {
		return Allow, nil
	}
	if d == NotFound || (registered && opts.HideNotFound) {
		return NotFound, nil
	}
	return Forbid, nil
}

func (g *Gate) decide(ctx context.Context, req Request, hooks []Hook, registered bool, opts TypeOptions, def Definition) (Decision, error) {
	for _, h := range hooks {
		d, err := h(ctx, req)
		if err != nil || d != Abstain {
			return d, err
		}
	}
	if registered && req.Ability.IsStandard() {
		if v, ok := opts.Overrides[req.Ability]; ok {
			return Decide(v), nil
		}
		return opts.Policy.Decide(ctx, req)
	}
	if def != nil {
		return def(ctx, req)
	}
	return Forbid, nil
}

// Allows is [Gate.Check] reduced to a yes or no; an error is returned as is, with false.
func (g *Gate) Allows(ctx context.Context, principal *Ref, ability Ability, subject any) (bool, error) {
	d, err := g.Check(ctx, principal, ability, subject)
	return err == nil && d.Allowed(), err
}
