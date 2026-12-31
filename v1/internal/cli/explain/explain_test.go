package explain

import (
	"bytes"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/registry"
	"github.com/getplumber/plumber/v1/internal/catalog"
)

var errWrite = errors.New("write failed")

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) {
	return 0, errWrite
}

func testControl() catalog.Control {
	return catalog.Control{
		Name:        "a",
		Analyzer:    "gitlab",
		Description: "control a",
		Issues: []catalog.Issue{
			{
				Code: "GL-A-1", OldCode: "ISSUE-1", Setting: "s1", Severity: "high", Title: "one",
				Description: "d1", Remediation: "r1", DocURL: "u1",
			},
			{
				Code: "GL-A-2", OldCode: "ISSUE-2", Setting: "s2", Severity: "low", Title: "two",
				Description: "d2", Remediation: "r2", DocURL: "u2",
			},
		},
	}
}

func testControls() []catalog.Control {
	return []catalog.Control{testControl(), {Name: "b", Analyzer: "mise", Description: "control b"}}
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
	ctrl, _, ok := lookup(allControls(), "gitlab.ci.image")
	require.True(t, ok)
	var page strings.Builder
	require.NoError(t, writeControl(&page, "gitlab.ci.image: "+ctrl.Description, ctrl, registry.RightsOf("gitlab.ci.image")))
	var group strings.Builder
	require.NoError(t, writeList(&group, controlsUnder(allControls(), "gitlab.ci")))
	ctrl.Issues = []catalog.Issue{ctrl.Issues[0]}
	require.Equal(t, "authorized_sources", ctrl.Issues[0].Setting)
	var checkPage strings.Builder
	require.NoError(t, writeControl(&checkPage, "gitlab.ci.image.authorized_sources: a check of gitlab.ci.image", ctrl, registry.RightsOf("gitlab.ci.image").For("authorized_sources")))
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
		{name: "control", args: []string{"gitlab.ci.image"}, want: want{error: assert.NoError, output: page.String()}},
		{name: "upper case", args: []string{"GITLAB.CI.IMAGE"}, want: want{error: assert.NoError, output: page.String()}},
		{name: "mixed case with spaces", args: []string{" Gitlab.CI.Image "}, want: want{error: assert.NoError, output: page.String()}},
		{name: "check", args: []string{"gitlab.ci.image.authorized_sources"}, want: want{error: assert.NoError, output: checkPage.String()}},
		{name: "group", args: []string{"gitlab.ci"}, want: want{error: assert.NoError, output: group.String()}},
		{name: "--json is unknown", args: []string{"container", "--json"}, want: want{error: assert.Error, message: "unknown flag: --json"}},
		{
			name: "issue code",
			args: []string{"GL-CI-IMAGE-1"},
			want: want{error: assert.Error, message: "GL-CI-IMAGE-1 belongs to gitlab.ci.image; run 'plumber explain gitlab.ci.image'"},
		},
		{
			name: "old code",
			args: []string{"ISSUE-101"},
			want: want{error: assert.Error, message: "ISSUE-101 is now GL-CI-IMAGE-1 (gitlab.ci.image); run 'plumber explain gitlab.ci.image'"},
		},
		{
			name: "control without its block",
			args: []string{"ci.image"},
			want: want{error: assert.Error, message: "unknown control ci.image; run 'plumber explain --list' to see the controls"},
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
	assert.True(t, slices.IsSortedFunc(controls, func(a, b catalog.Control) int { return strings.Compare(a.Path(), b.Path()) }))
	for _, c := range controls {
		assert.NotEmpty(t, c.Issues, c.Name)
	}
}

func TestControlsUnder(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		group string
		want  []string
	}{
		{name: "an analyzer", group: "gitlab", want: []string{"gitlab.a"}},
		{name: "a control", group: "gitlab.a", want: []string{}},
		{name: "a part of a name", group: "gitl", want: []string{}},
		{name: "empty", group: "", want: []string{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, controlNames(controlsUnder(testControls(), tt.group)))
		})
	}
}

func TestLookup(t *testing.T) {
	t.Parallel()
	type want struct {
		control string
		setting string
	}
	tests := []struct {
		name string
		arg  string
		want want
	}{
		{name: "a control", arg: "gitlab.a", want: want{control: "gitlab.a"}},
		{name: "a control without an issue", arg: "mise.b", want: want{control: "mise.b"}},
		{name: "a check", arg: "gitlab.a.s2", want: want{control: "gitlab.a", setting: "s2"}},
		{name: "an unknown check", arg: "gitlab.a.s3"},
		{name: "without its block", arg: "a"},
		{name: "after a block that hasn't it", arg: "mise.a"},
		{name: "after an unknown block", arg: "x.a"},
		{name: "issue code", arg: "GL-A-1"},
		{name: "empty", arg: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctrl, setting, ok := lookup(testControls(), tt.arg)
			require.Equal(t, tt.want.control != "", ok)
			if ok {
				assert.Equal(t, tt.want, want{control: ctrl.Path(), setting: setting})
			}
		})
	}
}

func TestLookupError(t *testing.T) {
	t.Parallel()
	controls := append(testControls(), catalog.Control{
		Name: "c", Analyzer: "github", Issues: []catalog.Issue{{Code: "GH-C-1", OldCode: "ISSUE-2"}, {Code: "GH-C-2"}},
	})
	const unknown = "; run 'plumber explain --list' to see the controls"
	tests := []struct {
		name string
		arg  string
		want string
	}{
		{name: "code", arg: "GL-A-1", want: "GL-A-1 belongs to gitlab.a; run 'plumber explain gitlab.a'"},
		{name: "code in lower case, with spaces", arg: " gh-c-2 ", want: "GH-C-2 belongs to github.c; run 'plumber explain github.c'"},
		{name: "old code", arg: "issue-1", want: "ISSUE-1 is now GL-A-1 (gitlab.a); run 'plumber explain gitlab.a'"},
		{name: "old number", arg: "1", want: "ISSUE-1 is now GL-A-1 (gitlab.a); run 'plumber explain gitlab.a'"},
		{name: "old code of two controls", arg: "ISSUE-2", want: "ISSUE-2 is now GL-A-2 (gitlab.a) and GH-C-1 (github.c); run 'plumber explain gitlab.a'"},
		{name: "unknown old code", arg: "ISSUE-3", want: "unknown control ISSUE-3" + unknown},
		{name: "old prefix alone", arg: "ISSUE-", want: "unknown control ISSUE-" + unknown},
		{name: "unknown name", arg: "bogus", want: "unknown control bogus" + unknown},
		{name: "empty", arg: "", want: "unknown control " + unknown},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.EqualError(t, lookupError(controls, tt.arg), tt.want)
		})
	}
}

func TestControlNames(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		controls []catalog.Control
		want     []string
	}{
		{name: "two controls", controls: testControls(), want: []string{"gitlab.a", "mise.b"}},
		{name: "none", controls: nil, want: []string{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, controlNames(tt.controls))
		})
	}
}

func TestWriteControl(t *testing.T) {
	t.Parallel()
	const two = `gitlab.a: control a

Token rights:
  Needed:       low
                for s1

GL-A-1  one
  Setting:      gitlab.a.s1
  Description:  d1
  Remediation:  r1
  Docs:         u1
────────────────────────────────────────────────────────────
GL-A-2  two
  Setting:      gitlab.a.s2
  Description:  d2
  Remediation:  r2
  Docs:         u2
`
	rights := registry.Rights{Needed: []registry.Right{{Name: "low", Checks: []string{"s1"}}}}
	single := testControl()
	single.Issues = single.Issues[:1]
	type want struct {
		error  assert.ErrorAssertionFunc
		output string
	}
	tests := []struct {
		name    string
		control catalog.Control
		failing bool
		want    want
	}{
		{name: "two issues", control: testControl(), want: want{error: assert.NoError, output: two}},
		{
			name:    "one issue, no rule",
			control: single,
			want: want{error: assert.NoError, output: "gitlab.a: control a\n\nToken rights:\n  Needed:       low\n                for s1\n\nGL-A-1  one\n" +
				"  Setting:      gitlab.a.s1\n  Description:  d1\n  Remediation:  r1\n  Docs:         u1\n"},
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
			tt.want.error(t, writeControl(w, "gitlab.a: control a", tt.control, rights))
			assert.Equal(t, tt.want.output, out.String())
		})
	}
}

func TestWriteList(t *testing.T) {
	t.Parallel()
	controls := []catalog.Control{
		{Name: "a", Analyzer: "gitlab", Description: "control a"},
		{Name: "bcd", Analyzer: "gitlab", Description: "control bcd"},
		{Name: "a", Analyzer: "mise", Description: "control a"},
	}
	type want struct {
		error  assert.ErrorAssertionFunc
		output string
	}
	tests := []struct {
		name     string
		controls []catalog.Control
		failing  bool
		want     want
	}{
		{name: "names aligned", controls: controls, want: want{error: assert.NoError, output: "gitlab:\n  gitlab.a    control a\n  gitlab.bcd  control bcd\n\nmise:\n  mise.a      control a\n"}},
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

func TestWriteRights(t *testing.T) {
	t.Parallel()
	low := registry.Right{Name: "low", Checks: []string{"a", "b"}}
	high := registry.Right{Name: "high", Checks: []string{"b"}}
	tests := []struct {
		name   string
		rights registry.Rights
		want   string
	}{
		{name: "no right of its own", want: "Token rights:\n  Needed:       only the right to read the files of the repository\n\n"},
		{
			name:   "two needed rights",
			rights: registry.Rights{Needed: []registry.Right{low, high}},
			want:   "Token rights:\n  Needed:       low\n                for a, b\n                high\n                for b\n\n",
		},
		{
			name:   "an optional right",
			rights: registry.Rights{Needed: []registry.Right{low}, Optional: []registry.Right{high}},
			want:   "Token rights:\n  Needed:       low\n                for a, b\n  Optional:     high\n                for b\n\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var out strings.Builder
			writeRights(&out, tt.rights)
			assert.Equal(t, tt.want, out.String())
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
