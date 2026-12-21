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
// A type registered without a policy is answered by the cascade ([NewCascade]): the class
// permission {type}.{action}, then for a persisted record the instance permission
// {type}.{key}.{action}, then {type}.own.{action} for a record that implements [Owned] and names
// the principal among its owners. Create asks only {type}.create; viewAny accepts {type}.view or
// {type}.own.view. A record that is not [Record.Persisted], even with a key already assigned, is
// answered from class permissions alone and is never asked for its owners. A store that also
// implements [PermissionLister] is read once per check, however many rungs the check climbs.
//
// When none of those holds, the shared rung answers. First the inherent steward: on a type with
// stewardship (see [Stewardship]), a principal among the record's owners manages it with no
// permission at all. A record with no owners of its own (not [Owned], or an empty owner list) is
// stewarded by the owners of its nearest [Contained] container that has owners. Then explicit
// grants from the gate's [GrantSource] ([UseGrants]), to the principal or to a role it holds in the
// check's team, resolved nearest-wins from the record up through its containers: at the first
// level with a grant that covers the ability, a deny beats an allow. An allow covers its ability and
// those below it, a deny its ability and those above it (manage covers view); view asks for view
// and every other ability for manage. When no grant covers the ability, the record's reach tier
// ([Visible]) is handed to the gate's [ReachResolver] ([DefaultReach] unless [UseReach] or the
// type's options name another), which says whom the tier opens the record to. Nothing on this rung
// ever refuses what the class, instance or owner rung allowed, or the steward: a deny refuses the
// grants and the tier only. A guest reaches the tier step alone, and only for a persisted record.
//
// # Listings
//
// [Gate.Listing] answers "which rows of this type may this principal list?" as a [Listing] value,
// from the [ListingColumns] the type is registered with. It holds every row when the principal
// holds {type}.view; else the principal's own rows (with {type}.own.view, or as the inherent
// steward), and the rows whose own tier the [ReachResolver] lists ([ReachResolver.ListableTiers])
// and that are not marked unlisted, and the rows with a direct allow grant, less the rows with a
// direct view deny. A deny never hides the principal's own rows. Listings read a record's own tier
// and its direct grants only: a row shared through its container opens and is not listed, and a
// deny on a container is not seen, so such a row can be listed and refused when opened. Listings
// read the grants on the whole type in one query ([TypeGrants]). Package sqlstore renders a listing
// as a condition for the host's own SELECT ([sqlstore.Store.Condition]).
//
// The package imports only the standard library. Package sqlstore keeps roles, permissions and
// grants on database/sql (SQLite and PostgreSQL) and implements [Permits] and [GrantSource]. Package
// laravel binds both to a Laravel for Go application; it alone imports go.laravel.com.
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
//   - Owners are read through [Owned.CascadeOwners], which takes the check's context and may fail:
//     a failure to read owners fails the check with an error, where PHP's relation query throws.
//     One interface covers PHP's three owner shapes (an owner column, a type-and-id pair, an owner
//     list); an owner matches only when both its type and its id match the principal's.
//   - Inherent stewardship is one per-type option and governs both the per-record check and the
//     listing, so an owner's own rows list exactly when their own page opens. Its default,
//     [StewardshipAuto], turns it on for a type whose records are [Visible]; a type that is not, but
//     whose owners should steward it (PHP's owner traits that declare inherent stewardship), is
//     registered with [StewardshipOn].
//   - The grant source is one per gate, wired with [UseGrants], where PHP configures one grant
//     model. With none wired, grants are inert and the steward still resolves.
//   - Containers are read through [Contained.CascadeContainers], nearest first, with the check's
//     context; a failure fails the check with an error. Owners and containers are read at most once
//     per check.
//   - The reach resolver receives the record, so a tier can depend on the record's team. The
//     tenant tier opens a record to members of that record's own team ([Teamed]; a role assigned
//     in that team, not one held in no team), and to every signed-in principal when the record has
//     no team, which is the PHP meaning. The resolver is asked for view or manage, as in PHP, and
//     may be chosen per type.
//   - A listing reads a record's own tier and its direct grants only; tiers and grants inherited
//     from a container are honoured by the per-record check, not by the listing.
//   - Grants apply to records that are not [Visible], in the per-record check and in the listing.
//     This is broader than PHP, which reads grants only for a model with HasVisibility.
//   - A listing in a team lists the rows of that team and the rows of no team; the rows of another
//     team, whose roles and grants could refuse them, are left out even when {type}.view is held.
//     Outside a team, only the rows of no team are listed by tier or grant. An inherent steward's
//     own rows list in every team, as their pages open in every team.
//   - A listed column holding NULL counts as listed; PHP lists only rows where it is true.
//   - {type}.view adds every row to the listing, alongside the principal's own and shared rows,
//     where PHP returns early; the result is the same when the class permission covers every row.
//   - Out of scope for v1: credential (token) scope, the entitlement resolver, off-table visibility
//     records, owner-stamping model hooks, GrantedExplicitly, and a MySQL schema.
package cascade
