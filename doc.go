// Package cascade is an authorization cascade for Go hosts, ported from the PHP package
// stephenr85/laravel-permission-cascade.
//
// It answers "may this principal do this to this record?" through a [Gate]: before hooks, abilities
// defined by name, and one policy per record type for the seven standard abilities ([ViewAny],
// [View], [Create], [Update], [Delete], [Restore], [ForceDelete]). Permission names are derived
// from the record type with [Name] and [Names] (document.update, document.42.update,
// document.own.update). Whether a principal holds a permission in a team is asked through one seam,
// [Permits], so a store plugs in without the rules knowing about it.
//
// The package imports only the standard library.
//
// # Principals, records and teams
//
// A principal is a [Ref] (a type and an id, both strings); a nil *Ref is a guest. A record is
// anything that implements [Record]. A check runs in a team: the record's own team when it
// implements [Teamed] and names one, else the team put on the context with [WithTeam], else none
// (see [TeamFor]).
//
// # Deliberate differences from the PHP package
//
// Each of these is a choice, not a regression:
//
//   - A record's own team wins over the request's team. The PHP package reads one global team id;
//     here a right held in one team never applies to another team's record.
//   - A type's permission segment is whatever [Typed.CascadeType] returns. PHP derives it from the
//     model's morph alias and warns once about an un-aliased class name; Go has no class names to
//     warn about.
//   - Name parts are slugged to ASCII letters and digits only: every run of other characters,
//     including underscores and non-ASCII letters, becomes "-". PHP's Str::slug transliterates
//     non-ASCII letters first. Empty parts are dropped, never joined as "..". PHP also drops a falsy
//     part such as "0"; Go keeps it, so a record whose key is "0" names "document.0.update".
//   - Registering a policy override for an ability outside the seven standard abilities is an
//     error at registration, as in PHP; registering the same type twice, or defining the same
//     ability name twice, is also an error, where Laravel silently replaces the first.
//   - Inherent stewardship is one per-type option and governs both the per-record check and the
//     listing, so an owner's own rows list exactly when their own page opens.
//   - The reach resolver receives the record, so a tier can depend on the record's team. The
//     tenant tier opens a record to members of that record's team.
//   - A listing reads a record's own tier and its direct grants only; tiers and grants inherited
//     from a container are honoured by the per-record check, not by the listing.
//   - Out of scope for v1: credential (token) scope, the entitlement resolver, off-table visibility
//     records, owner-stamping model hooks, GrantedExplicitly, and a MySQL schema.
package cascade
