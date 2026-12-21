package cascade

import (
	"fmt"
	"strings"
)

// Action names, the verbs in a permission name.
const (
	ActionView        = "view"
	ActionCreate      = "create"
	ActionUpdate      = "update"
	ActionDelete      = "delete"
	ActionRestore     = "restore"
	ActionForceDelete = "force-delete"
)

// Qualifiers, the segment between a type and an action.
const (
	QualifierOwn    = "own"
	QualifierShared = "shared"
)

// Name assembles a permission name from parts, joined with dots:
//
//   - a [Record] contributes its type and its key (document.42);
//   - any other [Typed], such as a [Type], contributes its type;
//   - a []string contributes each of its elements as a part;
//   - a string is split on dots, and each piece is slugged: lowercased, with every run of
//     characters other than ASCII letters and digits turned into "-" and leading or trailing "-"
//     trimmed ("Force Delete" becomes force-delete).
//
// Empty pieces are dropped. Name panics on a part of any other type, a programming error.
//
//	Name(Type("document"), "update")        // document.update
//	Name(doc, "update")                     // document.42.update
//	Name(Type("document"), "own", "update") // document.own.update
//	Name("Some.Nested", "Force Delete")     // some.nested.force-delete
func Name(parts ...any) string {
	var out []string
	for _, p := range parts {
		out = appendParts(out, p)
	}
	return strings.Join(out, ".")
}

func appendParts(out []string, p any) []string {
	switch v := p.(type) {
	case Record:
		out = appendParts(out, v.CascadeType())
		return appendParts(out, v.CascadeKey())
	case Typed:
		return appendParts(out, v.CascadeType())
	case []string:
		for _, s := range v {
			out = appendParts(out, s)
		}
		return out
	case string:
		for _, piece := range strings.Split(v, ".") {
			if s := slug(piece); s != "" {
				out = append(out, s)
			}
		}
		return out
	case nil:
		return out
	default:
		panic(fmt.Sprintf("cascade.Name: unsupported part %T", p))
	}
}

func slug(s string) string {
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			if dash && b.Len() > 0 {
				b.WriteByte('-')
			}
			dash = false
			b.WriteRune(r)
			continue
		}
		dash = true
	}
	return b.String()
}

// Names expands a type over actions and qualifiers: for each action in order, one name per
// qualifier in order, or the bare name when there are no qualifiers. An empty qualifier stands for
// the bare name.
//
//	Names(Type("widget"), []string{"view", "update"})          // widget.view, widget.update
//	Names(Type("widget"), []string{"update"}, "", "own")       // widget.update, widget.own.update
func Names(primary any, actions []string, qualifiers ...string) []string {
	if len(qualifiers) == 0 {
		qualifiers = []string{""}
	}
	names := make([]string, 0, len(actions)*len(qualifiers))
	for _, action := range actions {
		for _, q := range qualifiers {
			names = append(names, Name(primary, q, action))
		}
	}
	return names
}
