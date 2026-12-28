package model

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/yamldoc"
)

func TestDecode(t *testing.T) {
	t.Parallel()
	type want struct {
		value string
		empty bool
		error assert.ErrorAssertionFunc
	}
	tests := []struct {
		name string
		yaml string
		want want
	}{
		{name: "the root of the file", yaml: "a\n", want: want{value: "a", error: assert.NoError}},
		{name: "empty", want: want{empty: true, error: assert.NoError}},
		{name: "invalid YAML", yaml: "[\n", want: want{empty: true, error: assert.Error}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			root, err := decode([]byte(tt.yaml))
			tt.want.error(t, err)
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
			if uses := f.uses(node(t, tt.yaml)); uses != nil {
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
		{name: "a step at its uses, or at its first line", yaml: "- name: x\n  uses: acme/a@v1\n- run: echo\n", want: want{steps: []Step{{Uses: "acme/a@v1", Plumber: StepFacts{Line: 2}}, {Plumber: StepFacts{Line: 3}, Run: Scalar{Value: "echo", Line: 3}}}}},
		{name: "a script as written, and one on joined lines", yaml: "- run: |\n    a\n- run: >\n    b\n", want: want{steps: []Step{
			{Plumber: StepFacts{Line: 1}, Run: Scalar{Value: "a\n", Line: 2, Literal: true}}, {Plumber: StepFacts{Line: 3}, Run: Scalar{Value: "b\n", Line: 4}},
		}}},
		{name: "not a sequence", yaml: "a: b\n", want: want{problems: []yamldoc.Problem{{Line: 1, Message: "the steps of job x are a sequence"}}}},
		{name: "not a mapping", yaml: "- a\n", want: want{problems: []yamldoc.Problem{{Line: 1, Message: "a step of job x is a mapping"}}}},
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
