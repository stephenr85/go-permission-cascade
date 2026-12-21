// Package sqlstore keeps roles and permissions for the cascade on database/sql, and answers the
// cascade's [cascade.Permits] question from them.
//
// Its tables follow spatie/laravel-permission's names and columns where they overlap: permissions,
// roles, role_has_permissions, model_has_permissions and model_has_roles, with a team column
// (team_id by default) in teams mode. guard_name is dropped. Principal and team ids are stored as
// text, so integer, UUID and ULID keys share one shape.
//
// # Teams
//
// Every method takes a team id; "" means no team. A role belongs to a team, or to none, which makes
// it global: a global role can be assigned in any team. An assignment (a role or a direct
// permission given to a principal) is made in a team, and counts in that team only; an assignment
// made in no team counts in every team. A check that runs in no team counts only assignments made in
// no team. Membership in a team is holding any role there; the store keeps no teams table.
//
// # Grants
//
// access_grants holds explicit grants on records: view or manage, allow or deny, to a principal or
// to a role. A grant to a role applies to whoever holds the role in the team a check runs in. Its
// grantee type is [RoleGrantee] and its grantee id the role's id, so a principal type must not be
// named "role". The store is a [cascade.GrantSource]: wire it with [cascade.UseGrants].
//
// # Listings
//
// The store implements [cascade.TypeGrants], so a gate wired to it can build listings, and
// [Store.Condition] renders a [cascade.Listing] as a WHERE condition and its arguments on the listed
// type's table. Every column name in the condition is checked to be a plain identifier; values are
// always passed as arguments.
//
// The store supports SQLite and PostgreSQL. Queries are written with ? placeholders and rebound for
// PostgreSQL.
package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	cascade "github.com/stephenr85/go-permission-cascade"
)

// Conn is what the store runs its queries on: a *sql.DB, a *sql.Tx or a *sql.Conn.
type Conn interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// Dialect is the SQL dialect of the database.
type Dialect int

const (
	// SQLite is the default dialect.
	SQLite Dialect = iota
	// Postgres is PostgreSQL.
	Postgres
)

// Config configures a store.
type Config struct {
	// Dialect is the database's dialect; SQLite by default.
	Dialect Dialect
	// TeamColumn names the team column in roles, model_has_roles and model_has_permissions;
	// team_id by default. It must be a plain identifier.
	TeamColumn string
}

// ErrNotFound is returned when a role named in a call does not exist.
var ErrNotFound = errors.New("sqlstore: not found")

// Store keeps roles and permissions. It implements [cascade.Permits] and
// [cascade.PermissionLister].
type Store struct {
	conn    func(context.Context) Conn
	dialect Dialect
	team    string
}

var identifier = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// New returns a store that runs each call on the connection conn returns for the call's context,
// so a host can hand it the transaction a request is in.
func New(conn func(context.Context) Conn, cfg Config) (*Store, error) {
	if conn == nil {
		return nil, errors.New("sqlstore: New needs a connection function")
	}
	if cfg.TeamColumn == "" {
		cfg.TeamColumn = "team_id"
	}
	if !identifier.MatchString(cfg.TeamColumn) {
		return nil, fmt.Errorf("sqlstore: team column %q is not a plain identifier", cfg.TeamColumn)
	}
	if cfg.Dialect != SQLite && cfg.Dialect != Postgres {
		return nil, fmt.Errorf("sqlstore: unknown dialect %d", cfg.Dialect)
	}
	return &Store{conn: conn, dialect: cfg.Dialect, team: cfg.TeamColumn}, nil
}

// On returns a connection function that always answers c.
func On(c Conn) func(context.Context) Conn {
	return func(context.Context) Conn { return c }
}

// Schema returns the statements that create the store's tables, in order.
func (s *Store) Schema() []string {
	id := "INTEGER PRIMARY KEY AUTOINCREMENT"
	if s.dialect == Postgres {
		id = "BIGSERIAL PRIMARY KEY"
	}
	t := s.team
	return []string{
		`CREATE TABLE IF NOT EXISTS permissions (
	id ` + id + `,
	name VARCHAR(255) NOT NULL UNIQUE
)`,
		`CREATE TABLE IF NOT EXISTS roles (
	id ` + id + `,
	` + t + ` VARCHAR(255) NULL,
	name VARCHAR(255) NOT NULL
)`,
		`CREATE UNIQUE INDEX IF NOT EXISTS roles_team_name_unique ON roles (COALESCE(` + t + `, ''), name)`,
		`CREATE TABLE IF NOT EXISTS role_has_permissions (
	permission_id BIGINT NOT NULL REFERENCES permissions (id) ON DELETE CASCADE,
	role_id BIGINT NOT NULL REFERENCES roles (id) ON DELETE CASCADE,
	PRIMARY KEY (permission_id, role_id)
)`,
		`CREATE TABLE IF NOT EXISTS model_has_permissions (
	permission_id BIGINT NOT NULL REFERENCES permissions (id) ON DELETE CASCADE,
	model_type VARCHAR(255) NOT NULL,
	model_id VARCHAR(255) NOT NULL,
	` + t + ` VARCHAR(255) NULL
)`,
		`CREATE UNIQUE INDEX IF NOT EXISTS model_has_permissions_unique ON model_has_permissions (permission_id, model_type, model_id, COALESCE(` + t + `, ''))`,
		`CREATE INDEX IF NOT EXISTS model_has_permissions_model ON model_has_permissions (model_type, model_id)`,
		`CREATE TABLE IF NOT EXISTS model_has_roles (
	role_id BIGINT NOT NULL REFERENCES roles (id) ON DELETE CASCADE,
	model_type VARCHAR(255) NOT NULL,
	model_id VARCHAR(255) NOT NULL,
	` + t + ` VARCHAR(255) NULL
)`,
		`CREATE UNIQUE INDEX IF NOT EXISTS model_has_roles_unique ON model_has_roles (role_id, model_type, model_id, COALESCE(` + t + `, ''))`,
		`CREATE INDEX IF NOT EXISTS model_has_roles_model ON model_has_roles (model_type, model_id)`,
		`CREATE TABLE IF NOT EXISTS access_grants (
	id ` + id + `,
	grantable_type VARCHAR(255) NOT NULL,
	grantable_id VARCHAR(255) NOT NULL,
	grantee_type VARCHAR(255) NOT NULL,
	grantee_id VARCHAR(255) NOT NULL,
	ability VARCHAR(16) NOT NULL CHECK (ability IN ('view', 'manage')),
	effect VARCHAR(16) NOT NULL CHECK (effect IN ('allow', 'deny')),
	UNIQUE (grantable_type, grantable_id, grantee_type, grantee_id, ability, effect)
)`,
		`CREATE INDEX IF NOT EXISTS access_grants_grantee ON access_grants (grantee_type, grantee_id)`,
	}
}

// CreateSchema creates the store's tables, if they do not exist.
func (s *Store) CreateSchema(ctx context.Context) error {
	for _, stmt := range s.Schema() {
		if _, err := s.conn(ctx).ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("sqlstore: schema: %w", err)
		}
	}
	return nil
}

// rebind rewrites ? placeholders as $1, $2, ... for PostgreSQL. The store's queries have no ? in a
// literal.
func (s *Store) rebind(q string) string {
	if s.dialect != Postgres {
		return q
	}
	return numbered(q, 0)
}

func (s *Store) exec(ctx context.Context, q string, args ...any) (sql.Result, error) {
	return s.conn(ctx).ExecContext(ctx, s.rebind(q), args...)
}

func (s *Store) strings(ctx context.Context, q string, args ...any) ([]string, error) {
	rows, err := s.conn(ctx).QueryContext(ctx, s.rebind(q), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// teamIs returns a condition that matches the column col to team exactly ("" matches NULL), and
// its arguments.
func (s *Store) teamIs(col, team string) (string, []any) {
	if team == "" {
		return col + " IS NULL", nil
	}
	return col + " = ?", []any{team}
}

// teamCounts returns a condition that matches assignments counting in team: those made in team,
// and those made in no team.
func (s *Store) teamCounts(col, team string) (string, []any) {
	if team == "" {
		return col + " IS NULL", nil
	}
	return "(" + col + " = ? OR " + col + " IS NULL)", []any{team}
}

func nullable(team string) any {
	if team == "" {
		return nil
	}
	return team
}

// CreatePermission creates the permission name; it does nothing when the name exists.
func (s *Store) CreatePermission(ctx context.Context, name string) error {
	if name == "" {
		return errors.New("sqlstore: a permission needs a name")
	}
	_, err := s.exec(ctx, `INSERT INTO permissions (name) VALUES (?) ON CONFLICT DO NOTHING`, name)
	return wrap("create permission", err)
}

// CreateRole creates a role named name in team ("" for a global role); it does nothing when the role
// exists.
func (s *Store) CreateRole(ctx context.Context, team, name string) error {
	if name == "" {
		return errors.New("sqlstore: a role needs a name")
	}
	_, err := s.exec(ctx, `INSERT INTO roles (`+s.team+`, name) VALUES (?, ?) ON CONFLICT DO NOTHING`, nullable(team), name)
	return wrap("create role", err)
}

// roleID finds the role named name usable in team: the team's own role, else a global one.
func (s *Store) roleID(ctx context.Context, team, name string) (int64, error) {
	q := `SELECT id FROM roles WHERE name = ? AND ` + s.team + ` IS NULL`
	args := []any{name}
	if team != "" {
		q = `SELECT id FROM roles WHERE name = ? AND (` + s.team + ` = ? OR ` + s.team + ` IS NULL) ORDER BY ` + s.team + ` IS NULL`
		args = append(args, team)
	}
	rows, err := s.conn(ctx).QueryContext(ctx, s.rebind(q), args...)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return 0, err
		}
		if team == "" {
			return 0, fmt.Errorf("%w: global role %q", ErrNotFound, name)
		}
		return 0, fmt.Errorf("%w: role %q in team %q or global", ErrNotFound, name, team)
	}
	var id int64
	if err := rows.Scan(&id); err != nil {
		return 0, err
	}
	return id, rows.Close()
}

// GivePermissionToRole gives the permission name to the role named role usable in team (the team's
// own role, else a global one), creating the permission if it does not exist.
func (s *Store) GivePermissionToRole(ctx context.Context, team, role, permission string) error {
	if err := s.CreatePermission(ctx, permission); err != nil {
		return err
	}
	id, err := s.roleID(ctx, team, role)
	if err != nil {
		return wrap("give permission to role", err)
	}
	_, err = s.exec(ctx, `INSERT INTO role_has_permissions (permission_id, role_id)
SELECT id, CAST(? AS BIGINT) FROM permissions WHERE name = ? ON CONFLICT DO NOTHING`, id, permission)
	return wrap("give permission to role", err)
}

// RevokePermissionFromRole takes the permission name from the role named role usable in team.
func (s *Store) RevokePermissionFromRole(ctx context.Context, team, role, permission string) error {
	id, err := s.roleID(ctx, team, role)
	if err != nil {
		return wrap("revoke permission from role", err)
	}
	_, err = s.exec(ctx, `DELETE FROM role_has_permissions
WHERE role_id = ? AND permission_id IN (SELECT id FROM permissions WHERE name = ?)`, id, permission)
	return wrap("revoke permission from role", err)
}

// GivePermissionTo gives principal the permission name directly, in team ("" for every team),
// creating the permission if it does not exist.
func (s *Store) GivePermissionTo(ctx context.Context, principal cascade.Ref, team, permission string) error {
	if err := s.CreatePermission(ctx, permission); err != nil {
		return err
	}
	_, err := s.exec(ctx, `INSERT INTO model_has_permissions (permission_id, model_type, model_id, `+s.team+`)
SELECT id, CAST(? AS VARCHAR(255)), CAST(? AS VARCHAR(255)), CAST(? AS VARCHAR(255)) FROM permissions WHERE name = ? ON CONFLICT DO NOTHING`,
		principal.Type, principal.ID, nullable(team), permission)
	return wrap("give permission", err)
}

// RevokePermissionTo takes from principal the permission name given directly in team.
func (s *Store) RevokePermissionTo(ctx context.Context, principal cascade.Ref, team, permission string) error {
	cond, args := s.teamIs(s.team, team)
	_, err := s.exec(ctx, `DELETE FROM model_has_permissions
WHERE model_type = ? AND model_id = ? AND `+cond+` AND permission_id IN (SELECT id FROM permissions WHERE name = ?)`,
		slices.Concat([]any{principal.Type, principal.ID}, args, []any{permission})...)
	return wrap("revoke permission", err)
}

// AssignRole assigns principal the role named role in team ("" for every team). The role is the
// team's own role of that name, else a global one; a role of another team is never found.
func (s *Store) AssignRole(ctx context.Context, principal cascade.Ref, team, role string) error {
	id, err := s.roleID(ctx, team, role)
	if err != nil {
		return wrap("assign role", err)
	}
	_, err = s.exec(ctx, `INSERT INTO model_has_roles (role_id, model_type, model_id, `+s.team+`)
VALUES (?, ?, ?, ?) ON CONFLICT DO NOTHING`, id, principal.Type, principal.ID, nullable(team))
	return wrap("assign role", err)
}

// RemoveRole removes principal's assignment of the role named role in team.
func (s *Store) RemoveRole(ctx context.Context, principal cascade.Ref, team, role string) error {
	cond, args := s.teamIs(s.team, team)
	_, err := s.exec(ctx, `DELETE FROM model_has_roles
WHERE model_type = ? AND model_id = ? AND `+cond+` AND role_id IN (SELECT id FROM roles WHERE name = ?)`,
		slices.Concat([]any{principal.Type, principal.ID}, args, []any{role})...)
	return wrap("remove role", err)
}

// RemoveFromTeam removes every role and direct permission principal was given in team. Rights given
// in other teams, or in no team, stay.
func (s *Store) RemoveFromTeam(ctx context.Context, principal cascade.Ref, team string) error {
	if team == "" {
		return errors.New("sqlstore: RemoveFromTeam needs a team")
	}
	for _, table := range []string{"model_has_roles", "model_has_permissions"} {
		if _, err := s.exec(ctx, `DELETE FROM `+table+` WHERE model_type = ? AND model_id = ? AND `+s.team+` = ?`,
			principal.Type, principal.ID, team); err != nil {
			return wrap("remove from team", err)
		}
	}
	return nil
}

// Roles returns the names of the roles principal holds in team, sorted: those assigned in team and
// those assigned in no team.
func (s *Store) Roles(ctx context.Context, principal cascade.Ref, team string) ([]string, error) {
	cond, args := s.teamCounts("mr."+s.team, team)
	names, err := s.strings(ctx, `SELECT DISTINCT r.name FROM roles r JOIN model_has_roles mr ON mr.role_id = r.id
WHERE mr.model_type = ? AND mr.model_id = ? AND `+cond+` ORDER BY r.name`,
		slices.Concat([]any{principal.Type, principal.ID}, args)...)
	return names, wrap("roles", err)
}

// IsMember reports whether principal holds a role assigned in team itself; a role assigned in no
// team does not count, and neither does an empty team. It implements [cascade.TeamMembership].
func (s *Store) IsMember(ctx context.Context, principal cascade.Ref, team string) (bool, error) {
	if team == "" {
		return false, nil
	}
	names, err := s.strings(ctx, `SELECT model_id FROM model_has_roles
WHERE model_type = ? AND model_id = ? AND `+s.team+` = ? LIMIT 1`, principal.Type, principal.ID, team)
	return len(names) > 0, wrap("membership", err)
}

// held is the query for the permission names principal holds in team, directly or through a role.
func (s *Store) held(principal cascade.Ref, team string, extra string, extraArgs ...any) (string, []any) {
	dcond, dargs := s.teamCounts("mp."+s.team, team)
	rcond, rargs := s.teamCounts("mr."+s.team, team)
	q := `SELECT p.name FROM permissions p JOIN model_has_permissions mp ON mp.permission_id = p.id
WHERE mp.model_type = ? AND mp.model_id = ? AND ` + dcond + extra + `
UNION
SELECT p.name FROM permissions p
JOIN role_has_permissions rp ON rp.permission_id = p.id
JOIN model_has_roles mr ON mr.role_id = rp.role_id
WHERE mr.model_type = ? AND mr.model_id = ? AND ` + rcond + extra
	args := slices.Concat([]any{principal.Type, principal.ID}, dargs, extraArgs,
		[]any{principal.Type, principal.ID}, rargs, extraArgs)
	return q, args
}

func teamOf(team string, hasTeam bool) string {
	if !hasTeam {
		return ""
	}
	return team
}

// PermissionNames returns every permission name principal holds in the team, directly or through
// a role. It implements [cascade.PermissionLister].
func (s *Store) PermissionNames(ctx context.Context, principal cascade.Ref, team string, hasTeam bool) ([]string, error) {
	q, args := s.held(principal, teamOf(team, hasTeam), "")
	names, err := s.strings(ctx, q, args...)
	slices.Sort(names)
	return names, wrap("permission names", err)
}

// Permits reports whether principal holds the permission name in the team, directly or through a
// role. It implements [cascade.Permits].
func (s *Store) Permits(ctx context.Context, principal cascade.Ref, team string, hasTeam bool, name string) (bool, error) {
	q, args := s.held(principal, teamOf(team, hasTeam), " AND p.name = ?", name)
	names, err := s.strings(ctx, q, args...)
	return len(names) > 0, wrap("permits", err)
}

func wrap(op string, err error) error {
	if err == nil || errors.Is(err, ErrNotFound) {
		return err
	}
	return fmt.Errorf("sqlstore: %s: %w", op, err)
}

// RoleGrantee is the grantee type of a grant to a role.
const RoleGrantee = "role"

func checkGrant(on cascade.Ref, ability cascade.GrantAbility, effect cascade.Effect) error {
	if on.Type == "" || on.ID == "" {
		return errors.New("sqlstore: a grant needs a record type and key")
	}
	if ability != cascade.GrantView && ability != cascade.GrantManage {
		return fmt.Errorf("sqlstore: unknown grant ability %q", ability)
	}
	if effect != cascade.EffectAllow && effect != cascade.EffectDeny {
		return fmt.Errorf("sqlstore: unknown grant effect %q", effect)
	}
	return nil
}

func (s *Store) addGrant(ctx context.Context, on cascade.Ref, granteeType, granteeID string, ability cascade.GrantAbility, effect cascade.Effect) error {
	_, err := s.exec(ctx, `INSERT INTO access_grants (grantable_type, grantable_id, grantee_type, grantee_id, ability, effect)
VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING`, on.Type, on.ID, granteeType, granteeID, string(ability), string(effect))
	return wrap("grant", err)
}

func (s *Store) removeGrant(ctx context.Context, on cascade.Ref, granteeType, granteeID string, ability cascade.GrantAbility, effect cascade.Effect) error {
	_, err := s.exec(ctx, `DELETE FROM access_grants
WHERE grantable_type = ? AND grantable_id = ? AND grantee_type = ? AND grantee_id = ? AND ability = ? AND effect = ?`,
		on.Type, on.ID, granteeType, granteeID, string(ability), string(effect))
	return wrap("remove grant", err)
}

// Grant gives principal an explicit grant on the record on (its type and key); it does nothing when
// the grant exists. A grant to a role goes through [Store.GrantRole].
func (s *Store) Grant(ctx context.Context, on, principal cascade.Ref, ability cascade.GrantAbility, effect cascade.Effect) error {
	if err := checkGrant(on, ability, effect); err != nil {
		return err
	}
	if principal.Type == RoleGrantee {
		return fmt.Errorf("sqlstore: grantee type %q is reserved for roles; use GrantRole", RoleGrantee)
	}
	return s.addGrant(ctx, on, principal.Type, principal.ID, ability, effect)
}

// RemoveGrant removes the grant [Store.Grant] gave.
func (s *Store) RemoveGrant(ctx context.Context, on, principal cascade.Ref, ability cascade.GrantAbility, effect cascade.Effect) error {
	return s.removeGrant(ctx, on, principal.Type, principal.ID, ability, effect)
}

// GrantRole gives the role named role usable in team (the team's own role, else a global one) an
// explicit grant on the record on. It applies to whoever holds that role in the team a check runs
// in.
func (s *Store) GrantRole(ctx context.Context, on cascade.Ref, team, role string, ability cascade.GrantAbility, effect cascade.Effect) error {
	if err := checkGrant(on, ability, effect); err != nil {
		return err
	}
	id, err := s.roleID(ctx, team, role)
	if err != nil {
		return wrap("grant", err)
	}
	return s.addGrant(ctx, on, RoleGrantee, strconv.FormatInt(id, 10), ability, effect)
}

// RemoveRoleGrant removes the grant [Store.GrantRole] gave.
func (s *Store) RemoveRoleGrant(ctx context.Context, on cascade.Ref, team, role string, ability cascade.GrantAbility, effect cascade.Effect) error {
	id, err := s.roleID(ctx, team, role)
	if err != nil {
		return wrap("remove grant", err)
	}
	return s.removeGrant(ctx, on, RoleGrantee, strconv.FormatInt(id, 10), ability, effect)
}

// GrantsFor returns the grants on the records in chain to principal or to a role it holds in the
// team, in one query. It implements [cascade.GrantSource].
func (s *Store) GrantsFor(ctx context.Context, principal cascade.Ref, team string, hasTeam bool, chain []cascade.Ref) ([]cascade.Grant, error) {
	if len(chain) == 0 {
		return nil, nil
	}
	levels := make([]string, len(chain))
	var args []any
	for i, r := range chain {
		levels[i] = "(g.grantable_type = ? AND g.grantable_id = ?)"
		args = append(args, r.Type, r.ID)
	}
	return s.grants(ctx, "("+strings.Join(levels, " OR ")+")", args, principal, team, hasTeam)
}

// grants returns the grants matching where (a condition on access_grants g, with its arguments)
// whose grantee is principal or a role it holds in the team.
func (s *Store) grants(ctx context.Context, where string, whereArgs []any, principal cascade.Ref, team string, hasTeam bool) ([]cascade.Grant, error) {
	cond, targs := s.teamCounts("mr."+s.team, teamOf(team, hasTeam))
	q := `SELECT g.grantable_type, g.grantable_id, g.ability, g.effect FROM access_grants g
WHERE ` + where + `
AND ((g.grantee_type = ? AND g.grantee_id = ?)
  OR (g.grantee_type = ? AND g.grantee_id IN (
    SELECT CAST(mr.role_id AS VARCHAR(255)) FROM model_has_roles mr
    WHERE mr.model_type = ? AND mr.model_id = ? AND ` + cond + `)))`
	args := slices.Concat(whereArgs, []any{principal.Type, principal.ID, RoleGrantee, principal.Type, principal.ID}, targs)
	rows, err := s.conn(ctx).QueryContext(ctx, s.rebind(q), args...)
	if err != nil {
		return nil, wrap("grants", err)
	}
	defer rows.Close()
	var out []cascade.Grant
	for rows.Next() {
		var g cascade.Grant
		var ability, effect string
		if err := rows.Scan(&g.On.Type, &g.On.ID, &ability, &effect); err != nil {
			return nil, wrap("grants", err)
		}
		g.Ability, g.Effect = cascade.GrantAbility(ability), cascade.Effect(effect)
		out = append(out, g)
	}
	return out, wrap("grants", rows.Err())
}

var (
	_ cascade.Permits          = (*Store)(nil)
	_ cascade.PermissionLister = (*Store)(nil)
	_ cascade.GrantSource      = (*Store)(nil)
	_ cascade.TeamMembership   = (*Store)(nil)
)
