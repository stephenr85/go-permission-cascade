# go-permission-cascade

The Go counterpart of [laravel-permission-cascade](https://github.com/stephenr85/laravel-permission-cascade):
a host-agnostic authorization cascade for Go applications, written first for Laravel for Go (`go.laravel.com`)
hosts. Model-scoped permission names, a policy that resolves `model.action → model.{id}.action → model.own.action`
ownership, deny-capable grants with a visibility (reach) model, and team scoping.

Status: being planned. Nothing is usable yet.

## License

MIT
