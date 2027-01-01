package document

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
)

func values(pairs map[string]string) map[string]model.Scalar {
	out := map[string]model.Scalar{}
	for name, value := range pairs {
		out[name] = model.Scalar{Value: value}
	}
	return out
}

func TestCalls(t *testing.T) {
	t.Parallel()
	gate := func(unset string) *model.Action {
		return &model.Action{
			Plumber: model.File{Reference: model.Reference{Path: "gate"}}, Inputs: map[string]model.Input{"Flag": {Default: model.Scalar{Value: unset}}},
			Runs: model.Runs{Steps: []model.Step{{Plumber: model.StepFacts{Line: 1}, If: "inputs.flag != 'false'"}, {Plumber: model.StepFacts{Line: 2}}}},
		}
	}
	outer := &model.Action{Plumber: model.File{Reference: model.Reference{Path: "outer"}}, Runs: model.Runs{Steps: []model.Step{
		{Uses: "./gate", With: values(map[string]string{"flag": "fal${{ inputs.end }}"})},
	}}}
	type want struct {
		steps []int
	}
	tests := []struct {
		name      string
		uses      string
		unset     string
		with      map[string]string
		rewritten bool
		want      want
	}{
		{name: "not an action", uses: "docker://a", want: want{}},
		{name: "an action that isn't read", uses: "acme/a@v1", want: want{}},
		{name: "turned off by the caller, in another case", uses: "./gate", unset: "true", with: map[string]string{"FLAG": "False"}, want: want{steps: []int{2}}},
		{name: "turned off by default", uses: "./gate", unset: "false", want: want{steps: []int{2}}},
		{name: "turned on by the caller", uses: "./gate", unset: "false", with: map[string]string{"flag": "yes"}, want: want{steps: []int{1, 2}}},
		{name: "an expression hides the default", uses: "./gate", unset: "false", with: map[string]string{"flag": "${{ github.ref }}"}, want: want{steps: []int{1, 2}}},
		{name: "an empty default is a value", uses: "./gate", with: map[string]string{"flag": "false"}, want: want{steps: []int{2}}},
		{name: "a number hides the default", uses: "./gate", unset: "false", with: map[string]string{"flag": "1.10"}, rewritten: true, want: want{steps: []int{1, 2}}},
		{name: "a long text too", uses: "./gate", unset: "false", with: map[string]string{"flag": strings.Repeat("a", 101)}, want: want{steps: []int{1, 2}}},
		{name: "turned off through another action", uses: "./outer", unset: "true", with: map[string]string{"end": "se"}, want: want{steps: []int{2}}},
		{name: "not known through another action", uses: "./outer", unset: "true", want: want{steps: []int{1, 2}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			calls := (&Document{Imports: Imports{Actions: []*model.Action{gate(tt.unset), outer}}}).Calls()
			with := values(tt.with)
			for name, s := range with {
				s.Rewritten = tt.rewritten
				with[name] = s
			}
			call := calls.Of(model.Step{Uses: tt.uses, With: with}, model.Reference{}, nil)
			var got want
			if call != nil && call.Action == outer {
				call = calls.Of(outer.Runs.Steps[0], model.Reference{}, call)
			}
			if call != nil {
				for _, step := range call.Steps() {
					got.steps = append(got.steps, step.Plumber.Line)
				}
			}
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestCallsOf(t *testing.T) {
	t.Parallel()
	doc := &Document{Imports: Imports{Actions: []*model.Action{{Plumber: model.File{Reference: model.Reference{Path: "a"}}}}}}
	many := map[string]string{}
	for i := range 101 {
		many[fmt.Sprintf("i%d", i)] = "x"
	}
	type want struct {
		calls  int
		inputs int
	}
	tests := []struct {
		name string
		with func(i int) map[string]string
		work int
		want want
	}{
		{name: "one call for the same inputs", with: func(int) map[string]string { return map[string]string{"a": "x"} }, want: want{calls: 1, inputs: 1}},
		{name: "a limit on the calls of one action", with: func(i int) map[string]string { return map[string]string{"a": fmt.Sprintf("x%d", i)} }, want: want{calls: 65}},
		{name: "a limit on the work", with: func(int) map[string]string { return map[string]string{"a": "x"} }, work: maxInputWork, want: want{calls: 1}},
		{name: "a limit on the inputs", with: func(int) map[string]string { return many }, want: want{calls: 1}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			calls := doc.Calls()
			calls.work = tt.work
			seen := map[*Call]bool{}
			var last *Call
			for i := range 200 {
				last = calls.Of(model.Step{Uses: "./a", With: values(tt.with(i))}, model.Reference{}, nil)
				seen[last] = true
			}
			assert.Equal(t, tt.want, want{calls: len(seen), inputs: len(last.inputs)})
		})
	}
}

func TestDocumentActions(t *testing.T) {
	t.Parallel()
	action := func(name string, steps ...model.Step) *model.Action {
		return &model.Action{Plumber: model.File{Reference: model.Reference{Path: name}}, Runs: model.Runs{Steps: steps}}
	}
	gated := model.Step{Plumber: model.StepFacts{Line: 1}, Uses: "./inner", If: "inputs.on == 'yes'"}
	call := func(on string) model.Step {
		return model.Step{Uses: "./outer", With: values(map[string]string{"on": on})}
	}
	type want struct {
		steps []string
	}
	tests := []struct {
		name  string
		steps []model.Step
		want  want
	}{
		{name: "none called"},
		{name: "a step that never runs, and the action only it calls", steps: []model.Step{call("no")}, want: want{steps: []string{"outer 2"}}},
		{name: "a step that one of the calls runs", steps: []model.Step{call("no"), call("yes")}, want: want{steps: []string{"outer 1", "outer 2", "inner 3", "inner 4"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			doc := &Document{
				Workflows: []*model.Workflow{{Jobs: []model.Job{{Steps: tt.steps}}}},
				Imports: Imports{Actions: []*model.Action{
					action("outer", gated, model.Step{Plumber: model.StepFacts{Line: 2}}), action("inner", model.Step{Plumber: model.StepFacts{Line: 3}}, model.Step{Plumber: model.StepFacts{Line: 4}, Uses: "./inner"}),
				}},
			}
			var got want
			for _, a := range doc.Actions() {
				for _, s := range a.Runs.Steps {
					got.steps = append(got.steps, fmt.Sprintf("%s %d", a.Plumber.Reference.Path, s.Plumber.Line))
				}
			}
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestCallResolve(t *testing.T) {
	t.Parallel()
	type want struct {
		text string
	}
	tests := []struct {
		name string
		call *Call
		text string
		want want
	}{
		{name: "not in an action", text: "${{ inputs.a }}", want: want{text: "${{ inputs.a }}"}},
		{name: "known inputs only", call: &Call{inputs: map[string]string{"a": "x"}}, text: "${{ Inputs.A }}/${{ inputs.b }}/${{ github.sha }}", want: want{text: "x/${{ inputs.b }}/${{ github.sha }}"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.text, tt.call.Resolve(tt.text))
		})
	}
}

func TestCallsWalk(t *testing.T) {
	t.Parallel()
	action := func(path string, uses ...string) *model.Action {
		a := &model.Action{Plumber: model.File{Reference: model.Reference{Path: path}}}
		for _, u := range uses {
			a.Runs.Steps = append(a.Runs.Steps, model.Step{Uses: u})
		}
		return a
	}
	type want struct {
		paths []string
	}
	tests := []struct {
		name string
		uses []string
		stop int
		want want
	}{
		{name: "nothing called", uses: []string{"actions/checkout@v4"}},
		{name: "an action once, then the ones it calls", uses: []string{"./a", "./a"}, want: want{[]string{"a", "b"}}},
		{name: "stopped at the first", uses: []string{"./a", "./b"}, stop: 1, want: want{[]string{"a"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			doc := &Document{Imports: Imports{Actions: []*model.Action{action("a", "./b"), action("b", "./a")}}}
			walk := doc.Calls().Walk()
			for _, u := range tt.uses {
				walk.Follow(model.Step{Uses: u}, model.Reference{}, nil)
			}
			var got want
			for call := range walk.All() {
				got.paths = append(got.paths, call.Action.Plumber.Reference.Path)
				if len(got.paths) == tt.stop {
					break
				}
				for _, step := range call.Steps() {
					walk.Follow(step, call.Action.Plumber.Reference, call)
				}
			}
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestPassed(t *testing.T) {
	t.Parallel()
	value := func(text string) model.Scalar { return model.Scalar{Value: text} }
	type want struct {
		inputs Inputs
	}
	tests := []struct {
		name   string
		inputs map[string]model.Input
		with   map[string]model.Scalar
		caller Inputs
		want   want
	}{
		{name: "the default, or what the call sends", inputs: map[string]model.Input{"A": {Default: value("x")}, "b": {Default: value("y")}}, with: map[string]model.Scalar{"B": value("z")}, want: want{inputs: Inputs{"a": "x", "b": "z"}}},
		{name: "what the caller got", with: map[string]model.Scalar{"a": value("${{ inputs.b }}"), "c": value("${{ inputs.d }}")}, caller: Inputs{"b": "x"}, want: want{inputs: Inputs{"a": "x"}}},
		{name: "a text and no other type", inputs: map[string]model.Input{"a": {Type: "string"}, "b": {Type: "boolean", Default: value("true")}}, with: map[string]model.Scalar{"a": value("x")}, want: want{inputs: Inputs{"a": "x"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.inputs, Passed(tt.inputs, tt.with, tt.caller))
		})
	}
}
