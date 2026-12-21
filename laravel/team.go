package laravel

import (
	"go.laravel.com/web"

	cascade "github.com/stephenr85/go-permission-cascade"
)

// Team is a middleware that puts the request's team on its context, where the gate reads it
// ([cascade.WithTeam]): a permission held in another team does not count.
//
//	route.Middleware(cascadelaravel.Team{Resolve: currentTeam}).Get("/documents", documents.Index)
type Team struct {
	// Resolve returns the request's team, and false when the request has none; the request then
	// goes on without a team. An error fails the request.
	Resolve func(r *web.Request) (team string, ok bool, err error)
}

// Handle implements web.Middleware.
func (m Team) Handle(r *web.Request, next web.Next) *web.Response {
	team, ok, err := m.Resolve(r)
	if err != nil {
		return web.Fail(err)
	}
	if !ok {
		return next(r)
	}
	return next(r.WithContext(cascade.WithTeam(r, team)))
}
