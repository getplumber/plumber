package model

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/yamldoc"
)

func TestFileDecode(t *testing.T) {
	t.Parallel()
	type want struct {
		value    string
		empty    bool
		problems []yamldoc.Problem
		copied   yamldoc.Copies
		error    assert.ErrorAssertionFunc
	}
	tests := []struct {
		name string
		yaml string
		want want
	}{
		{name: "the root of the file", yaml: "a\n", want: want{value: "a", error: assert.NoError}},
		{name: "empty", want: want{empty: true, error: assert.NoError}},
		{name: "invalid YAML", yaml: "[\n", want: want{empty: true, error: assert.Error}},
		{name: "what the aliases copy", yaml: "[&a x, *a]\n", want: want{copied: yamldoc.Copies{Values: 1, Text: 1}, error: assert.NoError}},
		{
			name: "an alias in its own value",
			yaml: "&a [*a]\n",
			want: want{problems: []yamldoc.Problem{{Line: 1, Message: "an alias is inside the value it repeats, so it reads as null"}}, error: assert.NoError},
		},
		{
			name: "too many aliases",
			yaml: "x: &x [" + strings.Repeat("a, ", 200000) + "]\ny: *x\n",
			want: want{
				empty: true, copied: yamldoc.Copies{Values: 200001, Text: 200000},
				error: func(t assert.TestingT, err error, msgAndArgs ...any) bool {
					return assert.ErrorIs(t, err, yamldoc.ErrTooManyCopies, msgAndArgs...)
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var f File
			root, err := f.decode([]byte(tt.yaml))
			tt.want.error(t, err)
			assert.Equal(t, tt.want.problems, f.Problems)
			assert.Equal(t, tt.want.copied, f.Copied)
			if tt.want.empty {
				assert.Nil(t, root)
				return
			}
			assert.Equal(t, tt.want.value, root.Value)
		})
	}
}

func TestFileProblem(t *testing.T) {
	t.Parallel()
	type want struct {
		problems []yamldoc.Problem
	}
	tests := []struct {
		name string
		yaml string
		want want
	}{
		{name: "the line of the node", yaml: "\n\na\n", want: want{problems: []yamldoc.Problem{{Line: 3, Message: "x"}}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var f File
			f.problem(node(t, tt.yaml), "x")
			assert.Equal(t, tt.want.problems, f.Problems)
		})
	}
}

func TestFileUses(t *testing.T) {
	t.Parallel()
	type want struct {
		value    string
		problems []yamldoc.Problem
	}
	tests := []struct {
		name string
		yaml string
		want want
	}{
		{name: "a string", yaml: "uses: acme/a@v1\n", want: want{value: "acme/a@v1"}},
		{name: "none", yaml: "run: echo\n"},
		{name: "a sequence", yaml: "uses: [a]\n", want: want{problems: []yamldoc.Problem{{Line: 1, Message: "uses is a string"}}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var f File
			var value string
			if uses, written := f.uses(node(t, tt.yaml)); written {
				value = uses.Value
			}
			assert.Equal(t, tt.want.value, value)
			assert.Equal(t, tt.want.problems, f.Problems)
		})
	}
}

func TestFileSteps(t *testing.T) {
	t.Parallel()
	type want struct {
		steps    []Step
		problems []yamldoc.Problem
	}
	tests := []struct {
		name string
		yaml string
		want want
	}{
		{name: "no steps"},
		{name: "a step at its uses, or at its first line", yaml: "- name: x\n  uses: acme/a@v1\n- run: echo\n", want: want{steps: []Step{{Uses: "acme/a@v1", Plumber: StepFacts{Line: 2, LinesBefore: 1}}, {Plumber: StepFacts{Line: 3}, Run: Scalar{Value: "echo", Line: 3}}}}},
		{name: "a script as written, and one on joined lines", yaml: "- run: |\n    a\n- run: >\n    b\n", want: want{steps: []Step{
			{Plumber: StepFacts{Line: 1}, Run: Scalar{Value: "a\n", Line: 2, Literal: true}}, {Plumber: StepFacts{Line: 3}, Run: Scalar{Value: "b\n", Line: 4}},
		}}},
		{name: "not a sequence", yaml: "a: b\n", want: want{problems: []yamldoc.Problem{{Line: 1, Message: "the steps of job x are a sequence"}}}},
		{name: "not a mapping", yaml: "- a\n", want: want{problems: []yamldoc.Problem{{Line: 1, Message: "a step of job x is a mapping"}}}},
		{
			name: "a step whose uses is an alias, at its own line", yaml: "- uses: &a acme/a@v1\n- with: {b: c}\n  uses: *a\n",
			want: want{steps: []Step{{Uses: "acme/a@v1", Plumber: StepFacts{Line: 1}}, {Uses: "acme/a@v1", With: map[string]Scalar{"b": {Value: "c", Line: 2}}, Plumber: StepFacts{Line: 3, LinesBefore: 1}}}},
		},
		{
			name: "a step whose uses is merged, at its first line", yaml: "- &a\n  uses: acme/a@v1\n- name: b\n  <<: *a\n",
			want: want{steps: []Step{{Uses: "acme/a@v1", Plumber: StepFacts{Line: 2, LinesBefore: 1}}, {Uses: "acme/a@v1", Plumber: StepFacts{Line: 3}}}},
		},
		{name: "uses isn't a string", yaml: "- uses: [a]\n", want: want{steps: []Step{{Plumber: StepFacts{Line: 1}}}, problems: []yamldoc.Problem{{Line: 1, Message: "uses is a string"}}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var f File
			assert.Equal(t, tt.want.steps, f.steps(node(t, tt.yaml), "job x"))
			assert.Equal(t, tt.want.problems, f.Problems)
		})
	}
}
