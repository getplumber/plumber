package github

import (
	"strings"
	"testing"
)

// TestParseShellScriptLength pins the longest script that is parsed: the
// parser recurses on nested commands, so a longer one is not read.
func TestParseShellScriptLength(t *testing.T) {
	const script = "SHA=main\necho \"sha=$SHA\" >> $GITHUB_OUTPUT\n#"
	cases := []struct {
		name   string
		length int
		read   bool
	}{
		{"at the limit", maxScriptLen, true},
		{"over the limit", maxScriptLen + 1, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := parseShellScript(script + strings.Repeat("x", c.length-len(script)))
			if (len(got.outputs) == 1) != c.read || (len(got.assignments) == 1) != c.read {
				t.Errorf("outputs = %v, assignments = %v, want read = %v", got.outputs, got.assignments, c.read)
			}
		})
	}
}
