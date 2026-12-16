package explain

import (
	"bytes"
	"cmp"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/pkg/config/control"
)

var errWrite = errors.New("write failed")

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) {
	return 0, errWrite
}

func testControl() control.Control {
	return control.Control{
		Name:        "a",
		Description: "control a",
		Issues: []control.Issue{
			{
				Code: "ISSUE-1", Setting: "s1", Analyzers: []string{"gitlab-ci"}, Severity: "high", Title: "one",
				Description: "d1", Remediation: "r1", DocURL: "u1",
			},
			{
				Code: "ISSUE-2", Setting: "s2", Analyzers: []string{"github-actions", "gitlab-ci"}, Severity: "low", Title: "two",
				Description: "d2", Remediation: "r2", DocURL: "u2",
			},
		},
	}
}

func testControls() []control.Control {
	return []control.Control{testControl(), {Name: "b", Description: "control b"}}
}

func execute(t *testing.T, args ...string) (string, error) {
	t.Helper()
	cmd := NewCmd()
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.String(), err
}

func TestNewCmd(t *testing.T) {
	t.Parallel()
	ctrl, ok := lookup(allControls(), "container")
	require.True(t, ok)
	var page strings.Builder
	require.NoError(t, writeControl(&page, ctrl))
	var list strings.Builder
	require.NoError(t, writeList(&list, allControls()))
	type want struct {
		error   assert.ErrorAssertionFunc
		message string
		output  string
	}
	tests := []struct {
		name string
		args []string
		want want
	}{
		{name: "control", args: []string{"container"}, want: want{error: assert.NoError, output: page.String()}},
		{name: "upper case", args: []string{"CONTAINER"}, want: want{error: assert.NoError, output: page.String()}},
		{name: "mixed case with spaces", args: []string{" Container "}, want: want{error: assert.NoError, output: page.String()}},
		{name: "--json is unknown", args: []string{"container", "--json"}, want: want{error: assert.Error, message: "unknown flag: --json"}},
		{
			name: "issue code",
			args: []string{"ISSUE-101"},
			want: want{error: assert.Error, message: "ISSUE-101 belongs to control container; run 'plumber explain container'"},
		},
		{
			name: "issue number",
			args: []string{"101"},
			want: want{error: assert.Error, message: "ISSUE-101 belongs to control container; run 'plumber explain container'"},
		},
		{
			name: "unknown name",
			args: []string{"BOGUS"},
			want: want{error: assert.Error, message: "unknown control BOGUS; run 'plumber explain --list' to see the controls"},
		},
		{name: "--list", args: []string{"--list"}, want: want{error: assert.NoError, output: list.String()}},
		{name: "--list with a control", args: []string{"--list", "container"}, want: want{error: assert.Error}},
		{name: "no argument", args: []string{}, want: want{error: assert.Error}},
		{name: "two arguments", args: []string{"container", "actions"}, want: want{error: assert.Error}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := execute(t, tt.args...)
			tt.want.error(t, err)
			if tt.want.message != "" {
				require.EqualError(t, err, tt.want.message)
			}
			assert.Equal(t, tt.want.output, got)
		})
	}
}

func TestReadArgs(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		list bool
		args []string
		want string
	}{
		{name: "one", args: []string{"container"}},
		{name: "--list alone", list: true, args: nil},
		{name: "--list with a control", list: true, args: []string{"container"}, want: "explain --list takes no control (got 1 argument)"},
		{name: "unknown name is left to run", args: []string{"BOGUS"}},
		{name: "none", args: nil, want: "explain takes one control (got 0 arguments); run 'plumber explain --list' to see the controls"},
		{name: "two", args: []string{"a", "b"}, want: "explain takes one control (got 2 arguments); run 'plumber explain --list' to see the controls"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := &explainCommand{opts: explainOptions{List: tt.list}}
			err := c.readArgs(nil, tt.args)
			if tt.want == "" {
				assert.NoError(t, err)
				return
			}
			assert.EqualError(t, err, tt.want)
		})
	}
}

func TestCompleteControl(t *testing.T) {
	t.Parallel()
	type want struct {
		names     []string
		directive cobra.ShellCompDirective
	}
	tests := []struct {
		name string
		list bool
		args []string
		want want
	}{
		{name: "first argument", args: nil, want: want{names: controlNames(allControls()), directive: cobra.ShellCompDirectiveNoFileComp}},
		{name: "--list takes no control", list: true, args: nil, want: want{directive: cobra.ShellCompDirectiveNoFileComp}},
		{name: "second argument", args: []string{"container"}, want: want{directive: cobra.ShellCompDirectiveNoFileComp}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := &explainCommand{opts: explainOptions{List: tt.list}}
			names, directive := c.completeControl(nil, tt.args, "")
			assert.Equal(t, tt.want.names, names)
			assert.Equal(t, tt.want.directive, directive)
		})
	}
}

func TestAllControls(t *testing.T) {
	t.Parallel()
	controls := allControls()
	require.NotEmpty(t, controls)
	assert.True(t, slices.IsSortedFunc(controls, func(a, b control.Control) int { return strings.Compare(a.Name, b.Name) }))
	for _, c := range controls {
		assert.NotEmpty(t, c.Issues, c.Name)
		assert.True(t, slices.IsSortedFunc(c.Issues, func(a, b control.Issue) int {
			return cmp.Compare(codeNumber(a.Code), codeNumber(b.Code))
		}), c.Name)
	}
}

func TestLookup(t *testing.T) {
	t.Parallel()
	type want struct {
		name  string
		ok    bool
		codes []string
	}
	tests := []struct {
		name string
		arg  string
		want want
	}{
		{name: "exact", arg: "a", want: want{name: "a", ok: true}},
		{name: "case and spaces", arg: " B ", want: want{name: "b", ok: true}},
		{name: "after its block", arg: "GitHub.a", want: want{name: "github.a", ok: true, codes: []string{"ISSUE-2"}}},
		{name: "after another block", arg: "gitlab.a", want: want{name: "gitlab.a", ok: true, codes: []string{"ISSUE-1", "ISSUE-2"}}},
		{name: "after a block that hasn't it", arg: "mise.a", want: want{}},
		{name: "after an unknown block", arg: "x.a", want: want{}},
		{name: "unknown after a block", arg: "github.z", want: want{}},
		{name: "issue code", arg: "ISSUE-1", want: want{}},
		{name: "empty", arg: "", want: want{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, ok := lookup(testControls(), tt.arg)
			assert.Equal(t, tt.want.ok, ok)
			if !ok {
				return
			}
			assert.Equal(t, tt.want.name, got.Name)
			if tt.want.codes != nil {
				var codes []string
				for _, issue := range got.Issues {
					codes = append(codes, issue.Code)
				}
				assert.Equal(t, tt.want.codes, codes)
			}
		})
	}
}

func TestControlNames(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		controls []control.Control
		want     []string
	}{
		{name: "two controls", controls: testControls(), want: []string{"a", "b", "github.a", "gitlab.a"}},
		{name: "none", controls: nil, want: nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, controlNames(tt.controls))
		})
	}
}

func TestAnalyzers(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		control control.Control
		want    []string
	}{
		{name: "union of the issues", control: testControl(), want: []string{"github-actions", "gitlab-ci"}},
		{name: "no issue", control: control.Control{Name: "b"}, want: []string{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, analyzers(tt.control))
		})
	}
}

func TestWriteControl(t *testing.T) {
	t.Parallel()
	const two = `a: control a
Analyzers: github-actions, gitlab-ci

ISSUE-1  high  one
  Setting:      s1 (gitlab-ci)
  Description:  d1
  Remediation:  r1
  Docs:         u1
────────────────────────────────────────────────────────────
ISSUE-2  low  two
  Setting:      s2 (github-actions, gitlab-ci)
  Description:  d2
  Remediation:  r2
  Docs:         u2
`
	single := testControl()
	single.Issues = single.Issues[:1]
	type want struct {
		error  assert.ErrorAssertionFunc
		output string
	}
	tests := []struct {
		name    string
		control control.Control
		failing bool
		want    want
	}{
		{name: "two issues", control: testControl(), want: want{error: assert.NoError, output: two}},
		{
			name:    "one issue, no rule",
			control: single,
			want: want{error: assert.NoError, output: "a: control a\nAnalyzers: gitlab-ci\n\nISSUE-1  high  one\n" +
				"  Setting:      s1 (gitlab-ci)\n  Description:  d1\n  Remediation:  r1\n  Docs:         u1\n"},
		},
		{name: "write error", control: testControl(), failing: true, want: want{error: assert.Error}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var out bytes.Buffer
			w := io.Writer(&out)
			if tt.failing {
				w = failingWriter{}
			}
			tt.want.error(t, writeControl(w, tt.control))
			assert.Equal(t, tt.want.output, out.String())
		})
	}
}

func TestWriteList(t *testing.T) {
	t.Parallel()
	controls := []control.Control{
		{Name: "a", Description: "control a", Issues: []control.Issue{{Analyzers: []string{"gitlab-ci", "mise"}}}},
		{Name: "bcd", Description: "control bcd", Issues: []control.Issue{{Analyzers: []string{"gitlab-ci"}}}},
		{Name: "none", Description: "no issue"},
	}
	type want struct {
		error  assert.ErrorAssertionFunc
		output string
	}
	tests := []struct {
		name     string
		controls []control.Control
		failing  bool
		want     want
	}{
		{name: "names aligned", controls: controls, want: want{error: assert.NoError, output: "gitlab-ci:\n  gitlab.a    control a\n  gitlab.bcd  control bcd\n\nmise:\n  mise.a      control a\n"}},
		{name: "none", controls: nil, want: want{error: assert.NoError}},
		{name: "write error", controls: controls, failing: true, want: want{error: assert.Error}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var out bytes.Buffer
			w := io.Writer(&out)
			if tt.failing {
				w = failingWriter{}
			}
			tt.want.error(t, writeList(w, tt.controls))
			assert.Equal(t, tt.want.output, out.String())
		})
	}
}

func TestWrap(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		text string
		want string
	}{
		{name: "empty", text: "", want: ""},
		{name: "spaces only", text: "   ", want: ""},
		{name: "short", text: "a  b\nc", want: "a b c"},
		{
			name: "fits 74 columns after the 16-column label",
			text: strings.Repeat("word ", 20),
			want: strings.TrimSpace(strings.Repeat("word ", 11)) + "\n" + indent + strings.TrimSpace(strings.Repeat("word ", 9)),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, wrap(tt.text))
		})
	}
}

func TestControlOf(t *testing.T) {
	t.Parallel()
	type want struct {
		name string
		code string
		ok   bool
	}
	tests := []struct {
		name string
		arg  string
		want want
	}{
		{name: "full code", arg: "ISSUE-2", want: want{name: "a", code: "ISSUE-2", ok: true}},
		{name: "number", arg: "1", want: want{name: "a", code: "ISSUE-1", ok: true}},
		{name: "lower case with spaces", arg: " issue-1 ", want: want{name: "a", code: "ISSUE-1", ok: true}},
		{name: "unknown code", arg: "ISSUE-3", want: want{}},
		{name: "control name", arg: "a", want: want{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			name, code, ok := controlOf(testControls(), tt.arg)
			assert.Equal(t, tt.want, want{name: name, code: code, ok: ok})
		})
	}
}

func TestArguments(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		n    int
		want string
	}{
		{name: "none", n: 0, want: "0 arguments"},
		{name: "one", n: 1, want: "1 argument"},
		{name: "two", n: 2, want: "2 arguments"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, arguments(tt.n))
		})
	}
}

func TestCodeNumber(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		code string
		want int
	}{
		{name: "three digits", code: "ISSUE-101", want: 101},
		{name: "four digits", code: "ISSUE-1001", want: 1001},
		{name: "not a code", code: "BOGUS", want: 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, codeNumber(tt.code))
		})
	}
}
