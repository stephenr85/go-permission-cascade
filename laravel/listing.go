package laravel

import (
	"context"

	"go.laravel.com/model"

	cascade "github.com/stephenr85/go-permission-cascade"
)

// Listed returns a model scope that keeps the rows of t that user may find in a listing, on the
// team of ctx, for a query of T on the type's listing table:
//
//	scope, err := cascadelaravel.Listed[models.Document](r, auth.User[models.User](r), cascade.Type("document"))
//	docs, err := model.Query[models.Document]().Scope(scope).Where("title", "like", q).OrderBy("title").Get(r)
//
// The scope adds one condition, in parentheses, so it composes with the query's own filters and
// ordering. Its columns are qualified with the table's name: the query must not alias the table. A
// nil user is a guest. The type must be registered with listing columns.
func Listed[T any, U any, P User[U]](ctx context.Context, user *U, t cascade.Typed) (func(*model.Builder[T]) *model.Builder[T], error) {
	b := From(ctx)
	l, err := b.gate.Listing(ctx, Principal[U, P](user), t)
	if err != nil {
		return nil, err
	}
	// The SQLite store renders ? placeholders, which the query builder numbers for PostgreSQL.
	cond, args, err := b.stores.sqlite.Condition(l, 0)
	if err != nil {
		return nil, err
	}
	return func(q *model.Builder[T]) *model.Builder[T] { return q.WhereRaw(cond, args...) }, nil
}
