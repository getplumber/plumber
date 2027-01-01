package model

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/yamldoc"
)

func TestParseAction(t *testing.T) {
	t.Parallel()
	type want struct {
		runs     Runs
		problems []yamldoc.Problem
		error    assert.ErrorAssertionFunc
	}
	tests := []struct {
		name string
		yaml string
		want want
	}{
		{
			name: "composite",
			yaml: "runs:\n  using: composite\n  steps:\n    - run: echo\n    - uses: acme/setup@v1\n",
			want: want{runs: Runs{Using: "composite", Steps: []Step{{Plumber: StepFacts{Line: 4}, Run: Scalar{Value: "echo", Line: 4}}, {Uses: "acme/setup@v1", Plumber: StepFacts{Line: 5}}}}, error: assert.NoError},
		},
		{
			name: "docker image",
			yaml: "runs:\n  using: docker\n  image: docker://alpine:3\n",
			want: want{runs: Runs{Using: "docker", Image: "docker://alpine:3", Plumber: RunsFacts{ImageLine: 3}}, error: assert.NoError},
		},
		{name: "Dockerfile", yaml: "runs:\n  using: docker\n  image: Dockerfile\n", want: want{runs: Runs{Using: "docker", Image: "Dockerfile", Plumber: RunsFacts{ImageLine: 3}}, error: assert.NoError}},
		{name: "docker with no image", yaml: "runs:\n  using: docker\n", want: want{runs: Runs{Using: "docker"}, error: assert.NoError}},
		{name: "JavaScript", yaml: "runs:\n  using: node24\n  main: index.js\n", want: want{runs: Runs{Using: "node24", Main: "index.js"}, error: assert.NoError}},
		{name: "empty", want: want{error: assert.NoError}},
		{name: "no runs", yaml: "name: x\n", want: want{error: assert.NoError}},
		{name: "no using", yaml: "runs: {main: x}\n", want: want{error: assert.NoError}},
		{name: "not a mapping", yaml: "x\n", want: want{problems: []yamldoc.Problem{{Line: 1, Message: "an action is a mapping"}}, error: assert.NoError}},
		{name: "runs isn't a mapping", yaml: "runs: x\n", want: want{problems: []yamldoc.Problem{{Line: 1, Message: "runs is a mapping"}}, error: assert.NoError}},
		{
			name: "steps of the wrong shape",
			yaml: "runs:\n  using: composite\n  steps:\n    - x\n    - uses: [a]\n",
			want: want{
				runs:     Runs{Using: "composite", Steps: []Step{{Plumber: StepFacts{Line: 5}}}},
				problems: []yamldoc.Problem{{Line: 4, Message: "a step of the action is a mapping"}, {Line: 5, Message: "uses is a string"}},
				error:    assert.NoError,
			},
		},
		{name: "invalid YAML", yaml: "runs: [\n", want: want{error: assert.Error}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			a, err := ParseAction("action.yml", []byte(tt.yaml))
			tt.want.error(t, err)
			if err != nil {
				return
			}
			assert.Equal(t, &Action{Plumber: File{Path: "action.yml", Problems: tt.want.problems}, Runs: tt.want.runs}, a)
		})
	}
}

func TestInputs(t *testing.T) {
	t.Parallel()
	type want struct {
		inputs map[string]Input
	}
	tests := []struct {
		name  string
		yaml  string
		typed bool
		want  want
	}{
		{name: "none"},
		{name: "not a mapping", yaml: "a\n"},
		{name: "defaults only", yaml: "a: {default: true}\nb: {description: x}\nc: x\n", want: want{inputs: map[string]Input{"a": {Default: Scalar{Value: "true", Line: 1}}}}},
		{name: "their types", yaml: "a: {type: boolean}\nb: {description: x}\n", typed: true, want: want{inputs: map[string]Input{"a": {Type: "boolean"}}}},
		{name: "a type that nobody reads", yaml: "a: {type: boolean}\n", want: want{inputs: map[string]Input{}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.inputs, inputs(node(t, tt.yaml), tt.typed))
		})
	}
}
