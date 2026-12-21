package laravel_test

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"

	_ "github.com/jackc/pgx/v5/stdlib" // registers the "pgx" driver
	"go.laravel.com/db"
	"go.laravel.com/db/postgres"
	"go.laravel.com/db/sqlite"

	cascadelaravel "github.com/stephenr85/go-permission-cascade/laravel"
	"github.com/stephenr85/go-permission-cascade/sqlstore"
)

// PostgresVar names a PostgreSQL database URL. When it is set the binding's tests run on it too;
// RefreshDatabase creates numbered test databases beside it, so point it at a throwaway server.
const PostgresVar = "CASCADE_TEST_LARAVEL_POSTGRES_URL"

var storeTables = []string{"permissions", "roles", "role_has_permissions", "model_has_permissions", "model_has_roles", "access_grants"}

// rawDB opens an empty database of backend name outside any application: an in-memory SQLite
// database, or a fresh schema of the PostgreSQL database, dropped when the test ends.
func rawDB(t *testing.T, name string) *db.DB {
	t.Helper()
	u := "sqlite::memory:"
	if name == "postgres" {
		base := os.Getenv(PostgresVar)
		buf := make([]byte, 6)
		if _, err := rand.Read(buf); err != nil {
			t.Fatal(err)
		}
		schemaName := "cascade_schema_" + hex.EncodeToString(buf)
		admin, err := sql.Open("pgx", base)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { admin.Close() })
		if _, err := admin.Exec(`CREATE SCHEMA ` + schemaName); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { admin.Exec(`DROP SCHEMA ` + schemaName + ` CASCADE`) })
		parsed, err := url.Parse(base)
		if err != nil {
			t.Fatal(err)
		}
		q := parsed.Query()
		q.Set("search_path", schemaName)
		parsed.RawQuery = q.Encode()
		u = parsed.String()
	}
	d, err := db.Open(db.Config{URL: u, MaxConnections: 1}, sqlite.Driver, postgres.Driver)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

func backends() []string {
	if os.Getenv(PostgresVar) != "" {
		return []string{"sqlite", "postgres"}
	}
	return []string{"sqlite"}
}

// describe writes a table's columns, indexes and foreign keys as the schema inspector reports
// them, leaving out index names, which the schema builder chooses for the unique keys it writes.
//
// SQLite keeps a column's declared type as written and gives it only an affinity, so on SQLite a
// type is compared by its affinity, and an autoincrement key, which can never be NULL, is not
// compared for nullability. PostgreSQL is compared as reported.
func describe(t *testing.T, ctx context.Context, d *db.DB, table string) string {
	t.Helper()
	s := d.Schema()
	cols, err := s.Columns(ctx, table)
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, c := range cols {
		typ, null := c.Type, fmt.Sprint(c.Nullable)
		if d.Dialect() == db.SQLite {
			typ = affinity(typ)
			if c.AutoIncrement {
				null = "-"
			}
		}
		fmt.Fprintf(&b, "column %s %s null=%s auto=%v\n", c.Name, typ, null, c.AutoIncrement)
	}
	idx, err := s.Indexes(ctx, table)
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, i := range idx {
		name := ""
		if len(i.Columns) == 0 {
			// An expression index has no columns to tell it by.
			name = i.Name
		}
		lines = append(lines, fmt.Sprintf("index %s %v unique=%v primary=%v", name, i.Columns, i.Unique, i.Primary))
	}
	fks, err := s.ForeignKeys(ctx, table)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fks {
		lines = append(lines, fmt.Sprintf("foreign %v -> %s %v delete=%s", f.Columns, f.ForeignTable, f.ForeignColumns, strings.ToLower(f.OnDelete)))
	}
	slices.Sort(lines)
	b.WriteString(strings.Join(lines, "\n"))
	return b.String()
}

// affinity is a declared SQLite column type's affinity (https://sqlite.org/datatype3.html, 3.1).
func affinity(declared string) string {
	t := strings.ToUpper(declared)
	switch {
	case strings.Contains(t, "INT"):
		return "INTEGER"
	case strings.Contains(t, "CHAR"), strings.Contains(t, "CLOB"), strings.Contains(t, "TEXT"):
		return "TEXT"
	case t == "", strings.Contains(t, "BLOB"):
		return "BLOB"
	case strings.Contains(t, "REAL"), strings.Contains(t, "FLOA"), strings.Contains(t, "DOUB"):
		return "REAL"
	default:
		return "NUMERIC"
	}
}

// The migrations create the tables sqlstore's Schema does: the same columns, types, nullability,
// keys, unique and expression indexes, and foreign keys.
func TestMigrationsMatchTheStoreSchema(t *testing.T) {
	for _, name := range backends() {
		t.Run(name, func(t *testing.T) {
			for _, team := range []string{"", "org_id"} {
				ctx := context.Background()
				binding, err := cascadelaravel.New(cascadelaravel.Options{TeamColumn: team})
				if err != nil {
					t.Fatal(err)
				}
				migrated := rawDB(t, name)
				for _, m := range binding.Migrations() {
					if err := m.Run(migrated.Context(ctx)); err != nil {
						t.Fatal(err)
					}
				}
				dialect := sqlstore.SQLite
				if name == "postgres" {
					dialect = sqlstore.Postgres
				}
				direct := rawDB(t, name)
				store, err := sqlstore.New(sqlstore.On(direct), sqlstore.Config{Dialect: dialect, TeamColumn: team})
				if err != nil {
					t.Fatal(err)
				}
				if err := store.CreateSchema(ctx); err != nil {
					t.Fatal(err)
				}
				for _, table := range storeTables {
					got, want := describe(t, ctx, migrated, table), describe(t, ctx, direct, table)
					if got != want {
						t.Errorf("team column %q, table %s:\nmigrations:\n%s\nsqlstore:\n%s", team, table, got, want)
					}
				}
				tables, err := migrated.Schema().Tables(ctx)
				if err != nil {
					t.Fatal(err)
				}
				if len(tables) != len(storeTables) {
					t.Errorf("the migrations made %d tables, want %d: %v", len(tables), len(storeTables), tables)
				}
				checks(t, ctx, migrated, dialect)
			}
		})
	}
}

// checks shows the constraints the inspector does not report hold on the migrated tables: the
// access_grants CHECKs, and the unique indexes that count a NULL team as one value.
func checks(t *testing.T, ctx context.Context, d *db.DB, dialect sqlstore.Dialect) {
	t.Helper()
	q := `INSERT INTO access_grants (grantable_type, grantable_id, grantee_type, grantee_id, ability, effect) VALUES ('t', '1', 'user', '1', ?, ?)`
	if dialect == sqlstore.Postgres {
		q = strings.Replace(strings.Replace(q, "?", "$1", 1), "?", "$2", 1)
	}
	for _, bad := range [][2]string{{"own", "allow"}, {"view", "maybe"}} {
		if _, err := d.ExecContext(ctx, q, bad[0], bad[1]); err == nil {
			t.Errorf("access_grants took ability %q effect %q", bad[0], bad[1])
		}
	}
	if _, err := d.ExecContext(ctx, q, "manage", "deny"); err != nil {
		t.Errorf("access_grants refused manage/deny: %v", err)
	}
	for _, stmt := range []string{
		`INSERT INTO roles (name) VALUES ('r')`,
		`INSERT INTO permissions (name) VALUES ('p')`,
		`INSERT INTO model_has_roles (role_id, model_type, model_id) VALUES (1, 'user', '1')`,
		`INSERT INTO model_has_permissions (permission_id, model_type, model_id) VALUES (1, 'user', '1')`,
	} {
		if _, err := d.ExecContext(ctx, stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
		if _, err := d.ExecContext(ctx, stmt); err == nil {
			t.Errorf("%s was taken twice", stmt)
		}
	}
}

// Packages cascade and sqlstore do not import go.laravel.com: graph pruning keeps it out of a
// program that imports only them.
func TestTheCoreDoesNotImportTheFramework(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", "-test=false", "..", "../sqlstore").CombinedOutput()
	if err != nil {
		t.Fatalf("go list: %v\n%s", err, out)
	}
	deps := strings.Fields(string(out))
	if !slices.Contains(deps, "github.com/stephenr85/go-permission-cascade/sqlstore") {
		t.Fatalf("go list listed no sqlstore: %s", out)
	}
	for _, dep := range deps {
		if dep == "go.laravel.com" || strings.HasPrefix(dep, "go.laravel.com/") || strings.HasSuffix(dep, "/laravel") {
			t.Errorf("the core imports %s", dep)
		}
	}
}
