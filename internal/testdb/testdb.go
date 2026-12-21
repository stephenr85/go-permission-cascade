// Package testdb opens throwaway databases for the module's tests: an in-memory SQLite database
// always, and a PostgreSQL schema when CASCADE_TEST_POSTGRES_DSN names a server.
package testdb

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"os"
	"testing"

	_ "github.com/jackc/pgx/v5/stdlib" // registers the "pgx" driver
	_ "modernc.org/sqlite"             // registers the "sqlite" driver

	"github.com/stephenr85/go-permission-cascade/sqlstore"
)

// DSNVar names the environment variable that turns on the PostgreSQL backend.
const DSNVar = "CASCADE_TEST_POSTGRES_DSN"

// Backend is one database the tests run against.
type Backend struct {
	Name    string
	Dialect sqlstore.Dialect
	open    func(t *testing.T) *sql.DB
}

// Open returns a fresh, empty database, closed when the test ends.
func (b Backend) Open(t *testing.T) *sql.DB {
	t.Helper()
	return b.open(t)
}

// Backends returns SQLite, and PostgreSQL when DSNVar is set.
func Backends() []Backend {
	out := []Backend{{Name: "sqlite", Dialect: sqlstore.SQLite, open: openSQLite}}
	if dsn := os.Getenv(DSNVar); dsn != "" {
		out = append(out, Backend{Name: "postgres", Dialect: sqlstore.Postgres, open: func(t *testing.T) *sql.DB {
			return openPostgres(t, dsn)
		}})
	}
	return out
}

// Each runs fn once per backend, as a subtest named after it.
func Each(t *testing.T, fn func(t *testing.T, b Backend)) {
	t.Helper()
	for _, b := range Backends() {
		t.Run(b.Name, func(t *testing.T) { fn(t, b) })
	}
}

func openSQLite(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", "file::memory:?_pragma=foreign_keys(1)")
	if err != nil {
		t.Fatal(err)
	}
	// An in-memory SQLite database lives in one connection.
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	return db
}

// openPostgres gives the test its own schema, dropped when the test ends, on one connection whose
// search_path names it.
func openPostgres(t *testing.T, dsn string) *sql.DB {
	t.Helper()
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	buf := make([]byte, 6)
	if _, err := rand.Read(buf); err != nil {
		t.Fatal(err)
	}
	schema := "cascade_test_" + hex.EncodeToString(buf)
	if _, err := db.Exec(`CREATE SCHEMA ` + schema); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`SET search_path TO ` + schema); err != nil {
		t.Fatal(err)
	}
	// The schema is dropped on a connection of its own: a test may have closed db.
	t.Cleanup(func() {
		db.Close()
		admin, err := sql.Open("pgx", dsn)
		if err != nil {
			t.Error(err)
			return
		}
		defer admin.Close()
		if _, err := admin.Exec(`DROP SCHEMA ` + schema + ` CASCADE`); err != nil {
			t.Errorf("drop %s: %v", schema, err)
		}
	})
	return db
}
