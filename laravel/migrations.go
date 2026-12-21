package laravel

import (
	"context"

	"go.laravel.com/db"
	"go.laravel.com/schema"
)

// MigrationName is the name of the migration that creates the store's tables.
const MigrationName = "2026_12_21_000000_create_permission_cascade_tables"

// Migrations returns the migration that creates the store's tables, as sqlstore's Schema does, with
// the binding's team column.
func (b *Binding) Migrations() []db.Migration {
	return []db.Migration{{Name: MigrationName, Run: b.createTables}}
}

func (b *Binding) createTables(ctx context.Context) error {
	t := b.team
	steps := []func() error{
		func() error {
			return schema.Create(ctx, "permissions", func(table *schema.Blueprint) {
				table.ID()
				table.String("name").Unique()
			})
		},
		func() error {
			return schema.Create(ctx, "roles", func(table *schema.Blueprint) {
				table.ID()
				table.String(t).Nullable()
				table.String("name")
			})
		},
		func() error {
			return schema.Create(ctx, "role_has_permissions", func(table *schema.Blueprint) {
				table.BigInteger("permission_id")
				table.BigInteger("role_id")
				table.Foreign("permission_id").References("permissions", "id").CascadeOnDelete()
				table.Foreign("role_id").References("roles", "id").CascadeOnDelete()
				table.Primary("permission_id", "role_id")
			})
		},
		func() error {
			return schema.Create(ctx, "model_has_permissions", func(table *schema.Blueprint) {
				table.BigInteger("permission_id")
				table.String("model_type")
				table.String("model_id")
				table.String(t).Nullable()
				table.Foreign("permission_id").References("permissions", "id").CascadeOnDelete()
				table.Index("model_type", "model_id").Name("model_has_permissions_model")
			})
		},
		func() error {
			return schema.Create(ctx, "model_has_roles", func(table *schema.Blueprint) {
				table.BigInteger("role_id")
				table.String("model_type")
				table.String("model_id")
				table.String(t).Nullable()
				table.Foreign("role_id").References("roles", "id").CascadeOnDelete()
				table.Index("model_type", "model_id").Name("model_has_roles_model")
			})
		},
		func() error {
			return schema.Create(ctx, "access_grants", func(table *schema.Blueprint) {
				table.ID()
				table.String("grantable_type")
				table.String("grantable_id")
				table.String("grantee_type")
				table.String("grantee_id")
				table.String("ability").Length(16)
				table.String("effect").Length(16)
				table.Check("access_grants_ability_check", "ability IN ('view', 'manage')")
				table.Check("access_grants_effect_check", "effect IN ('allow', 'deny')")
				table.Unique("grantable_type", "grantable_id", "grantee_type", "grantee_id", "ability", "effect")
				table.Index("grantee_type", "grantee_id").Name("access_grants_grantee")
			})
		},
		// A team of NULL must count as one value in a unique key, which takes an expression index
		// the schema builder does not write.
		exec(ctx, `CREATE UNIQUE INDEX roles_team_name_unique ON roles (COALESCE(`+t+`, ''), name)`),
		exec(ctx, `CREATE UNIQUE INDEX model_has_permissions_unique ON model_has_permissions (permission_id, model_type, model_id, COALESCE(`+t+`, ''))`),
		exec(ctx, `CREATE UNIQUE INDEX model_has_roles_unique ON model_has_roles (role_id, model_type, model_id, COALESCE(`+t+`, ''))`),
	}
	for _, step := range steps {
		if err := step(); err != nil {
			return err
		}
	}
	return nil
}

func exec(ctx context.Context, stmt string) func() error {
	return func() error {
		_, err := db.Exec(ctx, stmt)
		return err
	}
}
