package cascade_test

import (
	"slices"
	"testing"

	cascade "github.com/stephenr85/go-permission-cascade"
)

// Ports PermissionNamerTest.php. Its two un-aliased-class warning cases have no Go counterpart: a
// type's segment is whatever CascadeType returns (see the package docs).

func TestNameClassLevel(t *testing.T) {
	if got := cascade.Name(cascade.Type("widget"), "update"); got != "widget.update" {
		t.Fatalf("got %q", got)
	}
}

func TestNameInstanceLevel(t *testing.T) {
	w := saved("widget", "42", "")
	if got := cascade.Name(w, "update"); got != "widget.42.update" {
		t.Fatalf("got %q", got)
	}
}

func TestNameOwnershipQualified(t *testing.T) {
	if got := cascade.Name(cascade.Type("widget"), cascade.QualifierOwn, "update"); got != "widget.own.update" {
		t.Fatalf("got %q", got)
	}
}

func TestNameSlugsDottedAndSpacedParts(t *testing.T) {
	if got := cascade.Name("Some.Nested", "Force Delete"); got != "some.nested.force-delete" {
		t.Fatalf("got %q", got)
	}
}

func TestNameSlugEdges(t *testing.T) {
	cases := map[string]string{
		"  Leading and trailing  ": "leading-and-trailing",
		"snake_case__name":         "snake-case-name",
		"a..b":                     "a.b",
		"Café":                     "caf",
		"v2":                       "v2",
	}
	for in, want := range cases {
		if got := cascade.Name(in); got != want {
			t.Errorf("Name(%q) = %q, want %q", in, got, want)
		}
	}
	if got := cascade.Name(cascade.Type("doc"), []string{"own", "update"}); got != "doc.own.update" {
		t.Errorf("slice part: got %q", got)
	}
	if got := cascade.Name(cascade.Type("doc"), "", "view"); got != "doc.view" {
		t.Errorf("empty part: got %q", got)
	}
}

func TestNamesExpandsActions(t *testing.T) {
	got := cascade.Names(cascade.Type("widget"), []string{"view", "update"})
	if want := []string{"widget.view", "widget.update"}; !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestNamesExpandsQualifiers(t *testing.T) {
	got := cascade.Names(cascade.Type("widget"), []string{"view", "update"}, "", "own", "shared")
	want := []string{
		"widget.view", "widget.own.view", "widget.shared.view",
		"widget.update", "widget.own.update", "widget.shared.update",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestStandardAbilityActions(t *testing.T) {
	want := map[cascade.Ability]string{
		cascade.ViewAny: "view", cascade.View: "view", cascade.Create: "create", cascade.Update: "update",
		cascade.Delete: "delete", cascade.Restore: "restore", cascade.ForceDelete: "force-delete",
	}
	for _, a := range cascade.StandardAbilities() {
		if !a.IsStandard() || a.Action() != want[a] {
			t.Errorf("%s: standard=%v action=%q", a, a.IsStandard(), a.Action())
		}
	}
	if a := cascade.Ability("publish"); a.IsStandard() || a.Action() != "" {
		t.Errorf("publish counted as standard")
	}
}
