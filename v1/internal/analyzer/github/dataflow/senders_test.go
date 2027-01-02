package dataflow

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/finding"
)

func TestCallGraphInput(t *testing.T) {
	t.Parallel()
	const (
		title  = "github.event.issue.title"
		sends  = "on: issues\njobs:\n  a:\n    if: j\n    steps:\n      - uses: ./x\n        if: s\n        with: {Text: \"${{ github.event.issue.title }}\"}\n"
		silent = "on: push\njobs:\n  a:\n    steps:\n      - uses: ./x\n"
	)
	action := func(input, step string) string {
		return "inputs:\n  text: " + input + "\nruns:\n  using: composite\n  steps:\n    - " + step + "\n"
	}
	prints := action("{}", "run: echo ${{ inputs.text }}")
	at := func(file string, line int) finding.Place { return finding.Place{File: file, Line: line} }
	sent := func(ref string, events []string, via ...finding.Place) Source {
		return Source{Ref: ref, Conditions: []string{}, Via: via, Events: events}
	}
	guarded := sent(title, []string{"issues"}, at("w0", 6))
	guarded.Conditions = []string{"j", "s"}
	type want struct {
		sources []Source
	}
	tests := []struct {
		name      string
		workflows []string
		actions   map[string]string
		want      want
	}{
		{name: "a step that sends a text", workflows: []string{sends}, actions: map[string]string{"x": prints}, want: want{sources: []Source{guarded}}},
		{
			name:      "what no outsider writes",
			workflows: []string{"on: push\njobs:\n  a:\n    steps:\n      - {uses: ./x, with: {text: \"${{ secrets.A }}${{ matrix.b }}\"}}\n"},
			actions:   map[string]string{"x": prints}, want: want{sources: []Source{}},
		},
		{name: "a step that sends nothing", workflows: []string{silent}, actions: map[string]string{"x": prints}, want: want{sources: []Source{}}},
		{name: "one step of two", workflows: []string{sends, silent}, actions: map[string]string{"x": prints}, want: want{sources: []Source{guarded}}},
		{
			name: "the default", workflows: []string{silent}, actions: map[string]string{"x": action("{default: \"${{ github.event.issue.title }}\"}", "run: echo ${{ inputs.text }}")},
			want: want{sources: []Source{sent(title, []string{"push"}, at("w0", 5))}},
		},
		{
			name:      "a job that only some events run",
			workflows: []string{"on: [issues, schedule, workflow_call]\njobs:\n  a:\n    if: github.event_name != 'issues'\n    steps:\n      - {uses: ./x, with: {text: \"${{ github.sha }}\"}}\n"},
			actions:   map[string]string{"x": prints}, want: want{sources: []Source{func() Source {
				s := sent("github.sha", []string{"schedule", "workflow_call"}, at("w0", 6))
				s.Conditions = []string{"github.event_name != 'issues'"}
				return s
			}()}},
		},
		{
			name:      "an output that only some events give",
			workflows: []string{"on: [issues, schedule]\njobs:\n  a:\n    steps:\n      - {id: s, if: github.event_name == 'schedule', run: 'echo \"o=${{ github.sha }}\" >> $GITHUB_OUTPUT'}\n      - {uses: ./x, with: {text: \"${{ steps.s.outputs.o }}\"}}\n"},
			actions:   map[string]string{"x": prints}, want: want{sources: []Source{func() Source {
				s := sent("github.sha", []string{"schedule"}, at("w0", 6))
				s.Conditions = []string{"github.event_name == 'schedule'"}
				return s
			}()}},
		},
		{
			name:      "an output of another event",
			workflows: []string{"on: [issues, schedule]\njobs:\n  a:\n    steps:\n      - {id: s, if: github.event_name == 'issues', run: 'echo \"o=${{ github.sha }}\" >> $GITHUB_OUTPUT'}\n      - {if: github.event_name == 'schedule', uses: ./x, with: {text: \"${{ steps.s.outputs.o }}\"}}\n"},
			actions:   map[string]string{"x": prints}, want: want{sources: []Source{func() Source {
				s := sent("github.sha", []string{"schedule"}, at("w0", 6))
				s.Conditions = []string{"github.event_name == 'schedule'", "github.event_name == 'issues'"}
				return s
			}()}},
		},
		{
			name:      "a job that no event runs",
			workflows: []string{"on: issues\njobs:\n  a:\n    if: github.event_name == 'push'\n    steps:\n      - {uses: ./x, with: {text: \"${{ github.sha }}\"}}\n"},
			actions:   map[string]string{"x": prints}, want: want{sources: []Source{func() Source {
				s := sent("github.sha", []string{"issues"}, at("w0", 6))
				s.Conditions = []string{"github.event_name == 'push'"}
				return s
			}()}},
		},
		{
			name: "through two actions", workflows: []string{sends},
			actions: map[string]string{"x": action("{}", "{uses: ./y, with: {text: \"${{ inputs.text }}\"}}"), "y": prints},
			want: want{sources: []Source{func() Source {
				s := guarded
				s.Via = []finding.Place{at("w0", 6), at("x", 6)}
				return s
			}()}},
		},
		{
			name: "a call that skips the step", workflows: []string{strings.Replace(sends, "with: {", "with: {mode: store, ", 1), silent + "        with: {mode: print, text: fixed}\n"},
			actions: map[string]string{"x": action("{}", "{if: inputs.mode == 'print', run: \"echo ${{ inputs.text }}\"}")},
			want:    want{sources: []Source{}},
		},
		{
			name: "a call that skips the action behind", workflows: []string{strings.Replace(sends, "with: {", "with: {mode: store, ", 1), silent + "        with: {mode: print, text: fixed}\n"},
			actions: map[string]string{"x": action("{}", "{uses: ./y, with: {mode: \"${{ inputs.mode }}\", text: \"${{ inputs.text }}\"}}"), "y": action("{}", "{if: inputs.mode == 'print', run: \"echo ${{ inputs.text }}\"}")},
			want:    want{sources: []Source{}},
		},
		{
			name: "a call that skips the step before", workflows: []string{strings.Replace(sends, "with: {", "with: {mode: store, ", 1), silent + "        with: {mode: print, text: fixed}\n"},
			actions: map[string]string{"x": action("{}", "{id: s, if: inputs.mode == 'print', run: \"echo \\\"t=${{ inputs.text }}\\\" >> $GITHUB_OUTPUT\"}\n    - run: echo ${{ steps.s.outputs.t }}")},
			want:    want{sources: []Source{}},
		},
		{
			name: "JSON that the call puts in a string", workflows: []string{strings.Replace(sends, "${{ github.event.issue.title }}", "f('${{ toJSON(github.event.issue.title) }}')", 1)},
			actions: map[string]string{"x": prints},
			want: want{sources: []Source{func() Source {
				s := guarded
				s.Transforms = InJSON
				return s
			}()}},
		},
		{
			name: "every input in JSON", workflows: []string{strings.Replace(sends, "with: {", "with: {Other: \"${{ github.sha }}\", ", 1)},
			actions: map[string]string{"x": action("{default: \"${{ github.head_ref }}\"}", "run: echo '${{ toJSON(inputs) }}'")},
			want: want{sources: []Source{func() Source {
				s := guarded
				s.Transforms = InJSON | JSONLiteral
				return s
			}(), func() Source {
				s := guarded
				s.Ref, s.Transforms = "github.sha", InJSON|JSONLiteral
				return s
			}()}},
		},
		{
			name: "every input joined", workflows: []string{sends}, actions: map[string]string{"x": action("{}", "run: \"echo ${{ join(inputs.*, ' ') }}\"")},
			want: want{sources: []Source{guarded}},
		},
		{
			name: "a default among every input", workflows: []string{silent},
			actions: map[string]string{"x": action("{default: \"${{ github.event.issue.title }}\"}", "run: \"echo ${{ join(inputs.*, ' ') }}\"")},
			want:    want{sources: []Source{sent(title, []string{"push"}, at("w0", 5))}},
		},
		{
			name: "every input through two actions", workflows: []string{sends},
			actions: map[string]string{"x": action("{}", "{uses: ./y, with: {text: \"${{ join(inputs.*) }}\"}}"), "y": action("{}", "run: \"echo ${{ join(inputs.*) }}\"")},
			want: want{sources: []Source{func() Source {
				s := guarded
				s.Via = []finding.Place{at("w0", 6), at("x", 6)}
				return s
			}()}},
		},
		{
			name: "every input of a call that sends nothing", workflows: []string{silent}, actions: map[string]string{"x": action("{}", "run: echo '${{ toJSON(inputs) }}'")},
			want: want{sources: []Source{}},
		},
		{
			name:      "an action that calls itself with every input",
			workflows: []string{silent},
			actions:   map[string]string{"x": action("{}", "{uses: ./x, with: {text: \"${{ toJSON(inputs) }}\"}}\n    - run: echo '${{ toJSON(inputs) }}'")},
			want:      want{sources: []Source{}},
		},
		{
			name:      "an action that calls itself",
			workflows: []string{silent},
			actions:   map[string]string{"x": action("{}", "{uses: ./x, with: {text: \"${{ inputs.text }}\"}}\n    - run: echo ${{ inputs.text }}")},
			want:      want{sources: []Source{}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			doc := &document.Document{}
			for i, text := range tt.workflows {
				w, err := model.Parse(fmt.Sprintf("w%d", i), []byte(text))
				require.NoError(t, err)
				doc.Workflows = append(doc.Workflows, w)
			}
			for name, text := range tt.actions {
				a, err := model.ParseAction(name, []byte(text))
				require.NoError(t, err)
				a.Plumber.Reference = model.Reference{Path: name}
				doc.Imports.Actions = append(doc.Imports.Actions, a)
			}
			var got []Source
			for tracer, step := range Steps(doc) {
				expressions, limit := tracer.Expressions(step.Job, step.Step)
				assert.Empty(t, limit)
				for _, e := range expressions {
					got = e.Sources
				}
			}
			assert.Equal(t, tt.want.sources, got)
		})
	}
}

func TestCallGraphInputOfWorkflow(t *testing.T) {
	t.Parallel()
	const reads = "    steps: [{if: inputs.dry != 'true', run: \"echo ${{ inputs.text }}\"}]\n"
	const called = "on: {workflow_call: {inputs: {dry: {type: boolean}, text: {default: \"${{ github.head_ref }}\"}}}}\njobs:\n  b:\n" + reads
	type want struct {
		sources []Source
	}
	via := []finding.Place{{File: "ci.yml", Line: 4}}
	tests := []struct {
		name  string
		calls string
		want  want
	}{
		{
			name: "the text of the call", calls: "on: issues\njobs:\n  a:\n    uses: ./called.yml\n    with: {text: \"${{ github.event.issue.body }}\"}\n",
			want: want{sources: []Source{{Ref: "github.event.issue.body", Conditions: []string{}, Via: via, Events: []string{"issues"}}}},
		},
		{
			name: "the default", calls: "on: pull_request_target\njobs:\n  a:\n    uses: ./called.yml\n",
			want: want{sources: []Source{{Ref: "github.head_ref", Conditions: []string{}, Via: via, Events: []string{"pull_request_target"}}}},
		},
		{
			name: "a job that a boolean may keep", calls: "on: issues\njobs:\n  a:\n    uses: ./called.yml\n    with: {dry: true, text: \"${{ github.event.issue.body }}\"}\n",
			want: want{sources: []Source{{Ref: "github.event.issue.body", Conditions: []string{}, Via: via, Events: []string{"issues"}}}},
		},
		{name: "no call", calls: "on: push\n", want: want{sources: []Source{{Ref: "inputs.text", Conditions: []string{}, Events: []string{"workflow_call"}}}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			doc := &document.Document{}
			for path, text := range map[string]string{"ci.yml": tt.calls, "called.yml": called} {
				w, err := model.Parse(path, []byte(text))
				require.NoError(t, err)
				doc.Workflows = append(doc.Workflows, w)
			}
			for tracer, step := range Steps(doc) {
				got, limit := tracer.Expressions(step.Job, step.Step)
				assert.Empty(t, limit)
				assert.Equal(t, tt.want.sources, got[0].Sources)
			}
		})
	}
}

func TestCallGraphInputOfCycle(t *testing.T) {
	t.Parallel()
	w, err := model.Parse("w", []byte("on: issues\njobs:\n  a:\n    steps:\n      - {uses: ./x, with: {a: \"${{ github.event.issue.title }}\"}}\n"))
	require.NoError(t, err)
	doc := &document.Document{Workflows: []*model.Workflow{w}}
	for name, step := range map[string]string{"x": "{uses: ./y, with: {b: \"${{ inputs.a }}\"}}", "y": "{uses: ./x, with: {a: \"${{ inputs.b }}\"}}"} {
		a, err := model.ParseAction(name, []byte("runs:\n  using: composite\n  steps:\n    - "+step+"\n"))
		require.NoError(t, err)
		a.Plumber.Reference = model.Reference{Path: name}
		doc.Imports.Actions = append(doc.Imports.Actions, a)
	}
	steps := doc.AllSteps()
	tests := []struct {
		name  string
		first string
		then  string
	}{
		{name: "from one end", first: "a", then: "b"},
		{name: "from the other", first: "b", then: "a"},
	}
	files := map[string]string{"a": "x", "b": "y"}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tracers := tracersOf(doc, steps)
			g := tracers[w].calls
			for _, name := range []string{tt.first, tt.then} {
				r, sent := g.input(files[name], name, "")
				assert.True(t, sent)
				require.NotEmpty(t, r.sources, name)
				assert.Equal(t, "github.event.issue.title", r.sources[0].Ref)
			}
		})
	}
}

func TestCallGraphInputOfManyCalls(t *testing.T) {
	t.Parallel()
	type want struct {
		sources int
		title   Source
	}
	tests := []struct {
		name  string
		calls int
		fixed []string
		want  want
	}{
		{name: "each text has few calls", calls: 40, fixed: []string{"sha", "ref"}, want: want{sources: 81, title: Source{Ref: "github.event.issue.title", Conditions: []string{}, Via: []finding.Place{{File: "w", Line: 5}}, Events: []string{"issues"}}}},
		{name: "the other texts have too many calls", calls: 130, fixed: []string{"sha", "ref"}, want: want{sources: 3, title: Source{Ref: "github.event.issue.title", Conditions: []string{}, Via: []finding.Place{{File: "w", Line: 5}}, Events: []string{"issues"}}}},
		{name: "too many in all", calls: 60, fixed: []string{"sha", "ref", "ref_name", "actor", "repository"}, want: want{sources: 6, title: Source{Ref: "github.event.issue.title", Conditions: []string{}, Events: []string{"issues"}}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var with strings.Builder
			for _, name := range tt.fixed {
				fmt.Fprintf(&with, "%s: \"${{ github.%s }}\", ", name, name)
			}
			fixed := strings.Repeat("      - {uses: ./x, with: {"+with.String()+"}}\n", tt.calls)
			w, err := model.Parse("w", []byte("on: issues\njobs:\n  a:\n    steps:\n      - {uses: ./x, with: {title: \"${{ github.event.issue.title }}\"}}\n"+fixed))
			require.NoError(t, err)
			a, err := model.ParseAction("x", []byte("runs:\n  using: composite\n  steps:\n    - run: \"echo ${{ join(inputs.*) }}\"\n"))
			require.NoError(t, err)
			a.Plumber.Reference = model.Reference{Path: "x"}
			doc := &document.Document{Workflows: []*model.Workflow{w}, Imports: document.Imports{Actions: []*model.Action{a}}}
			for tracer, step := range Steps(doc) {
				expressions, limit := tracer.Expressions(step.Job, step.Step)
				assert.Empty(t, limit)
				for _, e := range expressions {
					assert.Len(t, e.Sources, tt.want.sources)
					assert.Contains(t, e.Sources, tt.want.title)
				}
			}
		})
	}
}

func TestCallGraphInputReadBack(t *testing.T) {
	t.Parallel()
	type want struct {
		refs []string
	}
	tests := []struct {
		name string
		all  string
		text string
		want want
	}{
		{name: "the field of a stranger", all: "${{ toJSON(inputs) }}", text: "${{ fromJSON(inputs.all).Title }}", want: want{refs: []string{"github.event.issue.title"}}},
		{name: "another field", all: "${{ toJSON(inputs) }}", text: "${{ fromJSON(inputs.all).version }}", want: want{refs: []string{"github.sha"}}},
		{name: "another field, inside a function", all: "${{ toJSON(inputs) }}", text: "${{ format('v{0}', fromJSON(inputs.all)['version']) }}", want: want{refs: []string{"github.sha"}}},
		{name: "every field", all: "${{ toJSON(inputs) }}", text: "${{ join(fromJSON(inputs.all).*) }}", want: want{refs: []string{"github.event.issue.title", "github.sha"}}},
		{name: "a field of a larger object", all: "{\"from\": ${{ toJSON(inputs) }}}", text: "${{ fromJSON(inputs.all).from.title }}", want: want{refs: []string{"github.event.issue.title", "github.sha"}}},
		{name: "a field of an input that isn't known", all: "${{ toJSON(inputs) }}", text: "${{ fromJSON(inputs[matrix.name]).version }}", want: want{refs: []string{"github.sha"}}},
		{name: "a field of one input", all: "${{ toJSON(inputs.title) }}", text: "${{ fromJSON(inputs.all).version }}", want: want{refs: []string{"github.event.issue.title"}}},
		{name: "a field inside an unknown one", all: "${{ toJSON(inputs) }}", text: "${{ fromJSON(fromJSON(inputs.all)[matrix.name]).version }}", want: want{refs: []string{"github.event.issue.title", "github.sha"}}},
		{name: "a field that isn't a name", all: "${{ toJSON(inputs) }}", text: "${{ fromJSON(inputs.all)['a b'] }}", want: want{refs: []string{"github.event.issue.title", "github.sha"}}},
		{name: "every input, without JSON", all: "${{ inputs }}", text: "${{ inputs.all }}", want: want{refs: []string{}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			w, err := model.Parse("w", []byte("on: issues\njobs:\n  a:\n    steps:\n      - {uses: ./x, with: {title: \"${{ github.event.issue.title }}\", version: \"${{ github.sha }}\"}}\n"))
			require.NoError(t, err)
			doc := &document.Document{Workflows: []*model.Workflow{w}}
			for name, step := range map[string]string{"x": "uses: ./y\n      with:\n        all: '" + tt.all + "'", "y": "run: |\n        echo " + tt.text} {
				a, err := model.ParseAction(name, []byte("runs:\n  using: composite\n  steps:\n    - "+step+"\n"))
				require.NoError(t, err)
				a.Plumber.Reference = model.Reference{Path: name}
				doc.Imports.Actions = append(doc.Imports.Actions, a)
			}
			refs := []string{}
			for tracer, step := range Steps(doc) {
				expressions, limit := tracer.Expressions(step.Job, step.Step)
				assert.Empty(t, limit)
				for _, e := range expressions {
					for _, s := range e.Sources {
						refs = append(refs, s.Ref)
					}
				}
			}
			assert.Equal(t, tt.want.refs, refs)
		})
	}
}

func TestCallGraphInputBounded(t *testing.T) {
	t.Parallel()
	calls := "on: issues\njobs:\n  a:\n    steps:\n" + strings.Repeat("      - {uses: ./x, with: {text: \"${{ github.event.issue.title }}\"}}\n", 300)
	w, err := model.Parse("w", []byte(calls))
	require.NoError(t, err)
	doc := &document.Document{Workflows: []*model.Workflow{w}, Imports: document.Imports{Actions: []*model.Action{{
		Plumber: model.File{Path: "x", Reference: model.Reference{Path: "x"}},
		Runs:    model.Runs{Steps: []model.Step{{Run: model.Scalar{Value: "${{ inputs.text }}"}}}},
	}}}}
	for tracer, step := range Steps(doc) {
		if expressions, limit := tracer.Expressions(step.Job, step.Step); len(expressions) > 0 {
			assert.Empty(t, limit)
			assert.Equal(t, []Source{{Ref: "github.event.issue.title", Conditions: []string{}, Events: []string{"issues"}}}, expressions[0].Sources)
		}
	}
}
