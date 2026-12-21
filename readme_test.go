package cascade_test

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// The README quotes the worked example and the Laravel quick start, both of which go test compiles
// and runs. Every go block of the README must appear in one of them, line for line (indentation and
// runs of spaces aside), and the README's sample output must be the example's checked output.

var readmeSources = []string{"example_test.go", "laravel/quickstart_test.go", "laravel/laravel_test.go"}

func normalize(text string) []string {
	space := regexp.MustCompile(`\s+`)
	var lines []string
	for _, line := range strings.Split(text, "\n") {
		if line = strings.TrimSpace(space.ReplaceAllString(line, " ")); line != "" {
			lines = append(lines, line)
		}
	}
	return lines
}

func contains(haystack, needle []string) bool {
	for i := 0; i+len(needle) <= len(haystack); i++ {
		match := true
		for j := range needle {
			if haystack[i+j] != needle[j] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

func readmeBlocks(t *testing.T, lang string) []string {
	t.Helper()
	readme, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile("(?s)```" + lang + "\n(.*?)```")
	var blocks []string
	for _, m := range re.FindAllStringSubmatch(string(readme), -1) {
		blocks = append(blocks, m[1])
	}
	return blocks
}

func TestReadmeGoBlocksAreCheckedCode(t *testing.T) {
	var sources [][]string
	for _, name := range readmeSources {
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		sources = append(sources, normalize(string(src)))
	}
	blocks := readmeBlocks(t, "go")
	if len(blocks) < 8 {
		t.Fatalf("found %d go blocks in the README, want the example's and both quick starts'", len(blocks))
	}
	for _, block := range blocks {
		lines := normalize(block)
		found := false
		for _, src := range sources {
			if contains(src, lines) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("README go block is not in %v:\n%s", readmeSources, block)
		}
	}
}

func TestReadmeOutputIsTheExamplesOutput(t *testing.T) {
	src, err := os.ReadFile("example_test.go")
	if err != nil {
		t.Fatal(err)
	}
	_, out, ok := strings.Cut(string(src), "// Output:\n")
	if !ok {
		t.Fatal("example_test.go has no // Output: section")
	}
	var want []string
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "// ") {
			break
		}
		want = append(want, strings.TrimPrefix(line, "// "))
	}
	for _, block := range readmeBlocks(t, "text") {
		if strings.HasPrefix(block, want[0]) {
			if got := normalize(block); strings.Join(got, "\n") != strings.Join(want, "\n") {
				t.Errorf("README output:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
			}
			return
		}
	}
	t.Errorf("README does not show the example's output, which starts %q", want[0])
}
