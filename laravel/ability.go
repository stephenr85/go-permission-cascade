package laravel

import (
	"context"

	"go.laravel.com/auth"
	"go.laravel.com/model"

	cascade "github.com/stephenr85/go-permission-cascade"
)

// User is the constraint on the application's user model U: its pointer must identify the user.
type User[U any] interface {
	*U
	AuthIdentifier() string
}

// Principal returns the principal for user: its model's morph name and its AuthIdentifier. A nil
// user is a guest, and Principal returns nil.
func Principal[U any, P User[U]](user *U) *cascade.Ref {
	if user == nil {
		return nil
	}
	return &cascade.Ref{Type: model.MorphName[U](), ID: P(user).AuthIdentifier()}
}

// Ability returns an auth ability that asks the gate of ctx's binding whether the user may do
// ability to subject: a record, or a [cascade.Type] for create and viewAny. It is refused to a
// guest without asking; use [View] for an ability a guest may hold.
//
// An allowed check returns nil. A refusal is auth.DenyAsNotFound when the subject's type hides
// existence, and auth.Allow(false) (403) otherwise. A failure of the store returns its error.
func Ability[U any, P User[U]](ability cascade.Ability, subject any) auth.Ability[U] {
	return func(ctx context.Context, user *U) error { return check[U, P](ctx, user, ability, subject) }
}

// View returns the view ability on subject. It is a guest ability: a guest is asked about too,
// as a nil principal, and is let in where the record's reach opens it to guests.
func View[U any, P User[U]](subject any) auth.GuestAbility[U] {
	return func(ctx context.Context, user *U) error { return check[U, P](ctx, user, cascade.View, subject) }
}

// ViewAny returns the viewAny ability on a type.
func ViewAny[U any, P User[U]](t cascade.Typed) auth.Ability[U] {
	return Ability[U, P](cascade.ViewAny, t)
}

// Create returns the create ability on a type.
func Create[U any, P User[U]](t cascade.Typed) auth.Ability[U] {
	return Ability[U, P](cascade.Create, t)
}

// Update returns the update ability on a record.
func Update[U any, P User[U]](rec cascade.Record) auth.Ability[U] {
	return Ability[U, P](cascade.Update, rec)
}

// Delete returns the delete ability on a record.
func Delete[U any, P User[U]](rec cascade.Record) auth.Ability[U] {
	return Ability[U, P](cascade.Delete, rec)
}

// Restore returns the restore ability on a record.
func Restore[U any, P User[U]](rec cascade.Record) auth.Ability[U] {
	return Ability[U, P](cascade.Restore, rec)
}

// ForceDelete returns the forceDelete ability on a record.
func ForceDelete[U any, P User[U]](rec cascade.Record) auth.Ability[U] {
	return Ability[U, P](cascade.ForceDelete, rec)
}

func check[U any, P User[U]](ctx context.Context, user *U, ability cascade.Ability, subject any) error {
	d, err := From(ctx).gate.Check(ctx, Principal[U, P](user), ability, subject)
	switch {
	case err != nil:
		return err
	case d.HidesExistence():
		return auth.DenyAsNotFound()
	default:
		return auth.Allow(d == cascade.Allow)
	}
}
