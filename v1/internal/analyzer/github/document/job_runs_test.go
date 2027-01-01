package document

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/finding"
)

func TestDocumentJobRuns(t *testing.T) {
	t.Parallel()
	type want struct {
		runs     []string
		degraded int
	}
	tests := []struct {
		name    string
		files   map[string]string
		actions map[string]string
		want    want
	}{
		{
			name: "the secrets of a job, at their first line, without the token",
			files: map[string]string{"ci.yml": `on: issues
env: {A: "${{ secrets.A }}"}
jobs:
  build:
    container: {image: x, credentials: {password: "${{ secrets.C }}"}}
    services: {db: {image: y, env: {D: "${{ secrets.D }}"}}}
    steps:
      - run: |
          ls
          echo ${{ secrets.B }} ${{ secrets.GITHUB_TOKEN }}
      - uses: acme/a@v1
        with: {b: "${{ secrets.B }}"}
`},
			want: want{runs: []string{"ci.yml/build if=[] environments=[] secrets=[A:2 B:10 C:5 D:6] permissions=[] places=[ci.yml build []]"}},
		},
		{
			name:  "every secret",
			files: map[string]string{"ci.yml": "on: issues\njobs:\n  build:\n    env: {ALL: \"${{ toJSON(secrets) }}\"}\n"},
			want:  want{runs: []string{"ci.yml/build if=[] environments=[] secrets=[*:4] permissions=[] places=[ci.yml build []]"}},
		},
		{
			name: "the actions a job runs, one inside the other, with their conditions",
			files: map[string]string{
				"ci.yml": "on: issues\npermissions: write-all\njobs:\n  build:\n    if: job\n    steps:\n      - uses: ./a\n        if: step\n",
			},
			actions: map[string]string{"a": "runs:\n  using: composite\n  steps:\n    - uses: ./b\n      if: inner\n", "b": "runs:\n  using: composite\n  steps:\n    - uses: ./a\n"},
			want:    want{runs: []string{"ci.yml/build if=[job] environments=[] secrets=[] permissions=[*:write:2] places=[ci.yml build [] a/action.yml  [step] b/action.yml  [step inner]]"}},
		},
		{
			name: "a called workflow, with the secrets it gets and no more permissions than its caller",
			files: map[string]string{
				"ci.yml": `on: issues
permissions: {contents: write, issues: read}
jobs:
  named:
    if: a
    uses: ./.github/workflows/called.yml
    secrets: {KEY: "${{ secrets.REAL }}"}
  inherit:
    uses: ./.github/workflows/called.yml
    secrets: inherit
  none:
    uses: ./.github/workflows/called.yml
  gone:
    uses: ./.github/workflows/gone.yml
`,
				"called.yml": "on: workflow_call\njobs:\n  run:\n    if: b\n    permissions: {contents: write, packages: write}\n    env: {K: \"${{ secrets.KEY }}\"}\n",
			},
			want: want{runs: []string{
				"called.yml/run if=[a b] environments=[] secrets=[REAL:6] permissions=[contents:write:5] places=[called.yml run []]",
				"called.yml/run if=[b] environments=[] secrets=[KEY:6] permissions=[contents:write:5] places=[called.yml run []]",
				"called.yml/run if=[b] environments=[] secrets=[] permissions=[contents:write:5] places=[called.yml run []]",
			}},
		},
		{
			name: "a called workflow that reads every secret, with the permissions of its caller",
			files: map[string]string{
				"ci.yml":     "on: issues\njobs:\n  call:\n    permissions: {packages: write}\n    uses: ./.github/workflows/called.yml\n    secrets: {KEY: \"${{ secrets.REAL }}\"}\n",
				"called.yml": "on: workflow_call\njobs:\n  run:\n    env: {K: \"${{ toJSON(secrets) }}\"}\n",
			},
			want: want{runs: []string{"called.yml/run if=[] environments=[] secrets=[REAL:4] permissions=[packages:write:4] places=[called.yml run []]"}},
		},
		{
			name: "the conditions and the environments of the jobs it waits for, in the calling workflow too",
			files: map[string]string{
				"ci.yml": `on: issues
jobs:
  gate: {if: g, environment: {name: approve}}
  build: {needs: gate, if: b}
  report: {needs: [gate, build], if: always()}
  call: {needs: [gate], uses: ./.github/workflows/called.yml}
`,
				"called.yml": "on: workflow_call\njobs:\n  run: {environment: dev}\n",
			},
			want: want{runs: []string{
				"ci.yml/gate if=[g] environments=[approve:3] secrets=[] permissions=[] places=[ci.yml gate []]",
				"ci.yml/build if=[b g] environments=[approve:3] secrets=[] permissions=[] places=[ci.yml build []]",
				"ci.yml/report if=[always()] environments=[] secrets=[] permissions=[] places=[ci.yml report []]",
				"called.yml/run if=[g] environments=[approve:3 dev:3] secrets=[] permissions=[] places=[called.yml run []]",
			}},
		},
		{
			name: "the gates of a job that runs anyway",
			files: map[string]string{
				"ci.yml": `on: issues
jobs:
  gate: {if: g, environment: {name: approve}}
  any: {needs: gate, if: always()}
  success: {needs: gate, if: always() && needs.gate.result == 'success'}
  either: {needs: gate, if: always() || needs.gate.result == 'success'}
  noerror: {needs: gate, if: "!failure()"}
  after: {needs: any}
  skipped: {needs: gate, if: always() && (needs.gate.result == 'success' || needs.gate.result == 'skipped')}
  grouped: {needs: gate, if: "!(failure() || cancelled())"}
  nofailure: {needs: gate, if: "always() && !contains(needs.*.result, 'failure')"}
  both: {needs: gate, if: "!failure() && needs.gate.result == 'success'"}
  one: {needs: gate, if: "always() && contains(needs.*.result, 'success')"}
  oneof: {needs: [gate, free], if: "always() && contains(needs.*.result, 'success')"}
  onfailure: {needs: [gate, free], if: failure()}
  free: {}
  joined: {needs: [noerror, success], if: always() && needs.noerror.result == 'success' && needs.success.result == 'success'}
`,
			},
			want: want{runs: []string{
				"ci.yml/gate if=[g] environments=[approve:3] secrets=[] permissions=[] places=[ci.yml gate []]",
				"ci.yml/any if=[always()] environments=[] secrets=[] permissions=[] places=[ci.yml any []]",
				"ci.yml/success if=[always() && needs.gate.result == 'success' g] environments=[approve:3] secrets=[] permissions=[] places=[ci.yml success []]",
				"ci.yml/either if=[always() || needs.gate.result == 'success'] environments=[] secrets=[] permissions=[] places=[ci.yml either []]",
				"ci.yml/noerror if=[!failure()] environments=[approve:3] secrets=[] permissions=[] places=[ci.yml noerror []]",
				"ci.yml/after if=[always() g] environments=[approve:3] secrets=[] permissions=[] places=[ci.yml after []]",
				"ci.yml/skipped if=[always() && (needs.gate.result == 'success' || needs.gate.result == 'skipped')] environments=[approve:3] secrets=[] permissions=[] places=[ci.yml skipped []]",
				"ci.yml/grouped if=[!(failure() || cancelled())] environments=[approve:3] secrets=[] permissions=[] places=[ci.yml grouped []]",
				"ci.yml/nofailure if=[always() && !contains(needs.*.result, 'failure')] environments=[approve:3] secrets=[] permissions=[] places=[ci.yml nofailure []]",
				"ci.yml/both if=[!failure() && needs.gate.result == 'success' g] environments=[approve:3] secrets=[] permissions=[] places=[ci.yml both []]",
				"ci.yml/one if=[always() && contains(needs.*.result, 'success') g] environments=[approve:3] secrets=[] permissions=[] places=[ci.yml one []]",
				"ci.yml/oneof if=[always() && contains(needs.*.result, 'success')] environments=[] secrets=[] permissions=[] places=[ci.yml oneof []]",
				"ci.yml/onfailure if=[failure()] environments=[] secrets=[] permissions=[] places=[ci.yml onfailure []]",
				"ci.yml/free if=[] environments=[] secrets=[] permissions=[] places=[ci.yml free []]",
				"ci.yml/joined if=[always() && needs.noerror.result == 'success' && needs.success.result == 'success' always() && needs.gate.result == 'success' g !failure()] environments=[approve:3] secrets=[] permissions=[] places=[ci.yml joined []]",
			}},
		},
		{
			name: "the gates of a workflow that a needed job calls",
			files: map[string]string{
				"ci.yml": `on: issues
jobs:
  approve: {uses: ./.github/workflows/approve.yml}
  build: {needs: approve}
  success: {needs: approve, if: always() && needs.approve.result == 'success'}
  unread: {uses: acme/ci/.github/workflows/x.yml@v1}
  last: {needs: unread}
`,
				"approve.yml": `on: workflow_call
jobs:
  ask: {if: a, environment: external}
`,
			},
			want: want{runs: []string{
				"approve.yml/ask if=[a] environments=[external:3] secrets=[] permissions=[] places=[approve.yml ask []]",
				"ci.yml/build if=[a] environments=[external:3] secrets=[] permissions=[] places=[ci.yml build []]",
				"ci.yml/success if=[always() && needs.approve.result == 'success' a] environments=[external:3] secrets=[] permissions=[] places=[ci.yml success []]",
				"ci.yml/last if=[] environments=[acme/ci/.github/workflows/x.yml@v1 unread:6] secrets=[] permissions=[] places=[ci.yml last []]",
			}},
		},
		{
			name:    "too many actions",
			files:   map[string]string{"ci.yml": "on: issues\njobs:\n  a: {steps: [{uses: ./a0}]}\n  b: {steps: [{uses: ./a0}]}\n"},
			actions: nested(),
			want:    want{degraded: 1},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			doc := documentOf(t, tt.files, tt.actions)
			runs := doc.JobRuns()
			assert.Len(t, doc.Degraded.List(), tt.want.degraded)
			if tt.want.degraded > 0 {
				return
			}
			var got []string
			for _, run := range runs {
				got = append(got, describe(run))
			}
			assert.ElementsMatch(t, tt.want.runs, got)
		})
	}
}

func TestDocumentCallingJobs(t *testing.T) {
	t.Parallel()
	type want struct {
		runs []string
	}
	tests := []struct {
		name  string
		files map[string]string
		want  want
	}{
		{name: "no call", files: map[string]string{"ci.yml": "on: push\njobs:\n  a: {steps: [{run: ls}]}\n"}},
		{
			name: "what each call gives, without what its own file keeps",
			files: map[string]string{
				"ci.yml": `on: push
env: {KEPT: "${{ secrets.KEPT }}"}
jobs:
  named:
    uses: acme/ci/.github/workflows/x.yml@v1
    permissions: {contents: write}
    secrets: {token: "${{ secrets.A }}"}
  all:
    uses: ./.github/workflows/called.yml
    secrets: inherit
`,
				"called.yml": "on: workflow_call\njobs:\n  inner:\n    uses: acme/ci/.github/workflows/y.yml@v1\n    secrets: {token: \"${{ secrets.B }}\"}\n",
			},
			want: want{runs: []string{
				"ci.yml/named if=[] environments=[] secrets=[A:7] permissions=[contents:write:6] places=[ci.yml named []]",
				"ci.yml/all if=[] environments=[] secrets=[*:10] permissions=[] places=[ci.yml all []]",
				"called.yml/inner if=[] environments=[] secrets=[B:5] permissions=[] places=[called.yml inner []]",
			}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var got []string
			for _, run := range documentOf(t, tt.files, nil).CallingJobs() {
				got = append(got, describe(run))
			}
			assert.ElementsMatch(t, tt.want.runs, got)
		})
	}
}

func nested() map[string]string {
	out := map[string]string{}
	for i := range maxCallDepth {
		steps := strings.Repeat(fmt.Sprintf("    - uses: ./a%d\n", i+1), 4)
		out[fmt.Sprintf("a%d", i)] = "runs:\n  using: composite\n  steps:\n" + steps
	}
	return out
}

func documentOf(t *testing.T, files, actions map[string]string) *Document {
	t.Helper()
	doc := &Document{Degraded: &analyzer.Degraded{}}
	for name, src := range files {
		w, err := model.Parse(model.WorkflowsDir+"/"+name, []byte(src))
		require.NoError(t, err)
		doc.Workflows = append(doc.Workflows, w)
	}
	for name, src := range actions {
		a, err := model.ParseAction(name+"/action.yml", []byte(src))
		require.NoError(t, err)
		a.Plumber.Reference = model.Reference{Path: name}
		doc.Imports.Actions = append(doc.Imports.Actions, a)
	}
	return doc
}

func describe(run JobRun) string {
	short := func(path string) string { return path[len(model.WorkflowsDir)+1:] }
	secrets, permissions, places := []string{}, []string{}, []string{}
	for _, s := range run.Secrets {
		secrets = append(secrets, fmt.Sprintf("%s:%d", s.Name, s.Line))
	}
	for _, p := range run.Permissions {
		permissions = append(permissions, fmt.Sprintf("%s:%s:%d", p.Scope, p.Level, p.Line))
	}
	for i, p := range run.Places {
		file := p.File
		if i == 0 {
			file = short(file)
		}
		places = append(places, fmt.Sprintf("%s %s %v", file, p.Job, p.Conditions))
	}
	environments := []string{}
	for _, e := range run.Environments {
		name := e.Name
		if e.Unread != "" {
			name = e.Unread + " unread"
		}
		environments = append(environments, fmt.Sprintf("%s:%d", name, e.Line))
	}
	return fmt.Sprintf("%s/%s if=%v environments=%v secrets=%v permissions=%v places=%v", short(run.Workflow.Plumber.Path), run.Job.ID, run.Conditions, environments, secrets, permissions, places)
}

func TestPlaceConditionsAt(t *testing.T) {
	t.Parallel()
	place := Place{Conditions: []string{"action"}, Steps: []model.Step{
		{Plumber: model.StepFacts{Line: 3}, If: "first"}, {Plumber: model.StepFacts{Line: 7}},
		{Plumber: model.StepFacts{Line: 9}, If: "one"}, {Plumber: model.StepFacts{Line: 9}, If: "two"},
		{Plumber: model.StepFacts{Line: 14, LinesBefore: 3}, If: "script"},
	}}
	type want struct {
		conditions []string
	}
	tests := []struct {
		name string
		line int
		want want
	}{
		{name: "in the first step", line: 5, want: want{conditions: []string{"action", "first"}}},
		{name: "in a step without a condition", line: 8, want: want{conditions: []string{"action"}}},
		{name: "two steps on the line", line: 9, want: want{conditions: []string{"action"}}},
		{name: "in a step, above its uses", line: 12, want: want{conditions: []string{"action", "script"}}},
		{name: "before the steps", line: 1, want: want{conditions: []string{"action"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.conditions, place.ConditionsAt(tt.line))
		})
	}
}

func TestPlaceStepAt(t *testing.T) {
	t.Parallel()
	place := Place{
		File:   "a/action.yml",
		Steps:  []model.Step{{ID: "first", Plumber: model.StepFacts{Line: 3}}, {ID: "second", Plumber: model.StepFacts{Line: 7}}, {ID: "checkout", Plumber: model.StepFacts{Line: 9}}, {ID: "first", Plumber: model.StepFacts{Line: 3}}},
		caller: &Place{File: "ci.yml", Steps: []model.Step{{ID: "before"}, {ID: "action"}, {ID: "outer"}}}, step: 1,
	}
	type want struct {
		step  string
		next  []string
		found bool
	}
	tests := []struct {
		name string
		line int
		want want
	}{
		{name: "the first", line: 4, want: want{step: "first", next: []string{"a/action.yml second", "a/action.yml checkout", "a/action.yml first", "ci.yml outer"}, found: true}},
		{name: "the last", line: 7, want: want{step: "second", next: []string{"a/action.yml checkout", "a/action.yml first", "ci.yml outer"}, found: true}},
		{name: "a step written higher in the file, used again", line: 9, want: want{step: "checkout", next: []string{"a/action.yml first", "ci.yml outer"}, found: true}},
		{name: "before the steps", line: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			step, next, found := place.StepAt(tt.line)
			var names []string
			for _, s := range next {
				names = append(names, s.File+" "+s.ID)
			}
			assert.Equal(t, tt.want, want{step: step.ID, next: names, found: found})
		})
	}
}

func TestPlaceGoesThrough(t *testing.T) {
	t.Parallel()
	at := func(file string, line int) finding.Place { return finding.Place{File: file, Line: line} }
	place := Place{calls: []finding.Place{at("ci.yml", 9), at("called.yml", 7)}}
	type want struct {
		through bool
	}
	tests := []struct {
		name string
		via  []finding.Place
		want want
	}{
		{name: "nothing sent", want: want{through: true}},
		{name: "the step and the job that calls", via: []finding.Place{at("ci.yml", 9), at("called.yml", 7)}, want: want{through: true}},
		{name: "only the step", via: []finding.Place{at("called.yml", 7)}, want: want{through: true}},
		{name: "another step", via: []finding.Place{at("called.yml", 3)}},
		{name: "another job", via: []finding.Place{at("other.yml", 9), at("called.yml", 7)}},
		{name: "more calls than the place", via: []finding.Place{at("top.yml", 1), at("ci.yml", 9), at("called.yml", 7)}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.through, place.GoesThrough(tt.via))
		})
	}
}

func TestPlaceBeside(t *testing.T) {
	t.Parallel()
	place := Place{File: "ci.yml", Steps: []model.Step{
		{ID: "background", Plumber: model.StepFacts{RunsBeside: 2}}, {ID: "alone"}, {ID: "last beside"}, {ID: "after"},
	}}
	type want struct {
		next     []string
		followed bool
	}
	tests := []struct {
		name string
		step int
		want want
	}{
		{name: "the one in the background", step: 0, want: want{next: []string{"alone", "last beside", "after"}, followed: true}},
		{name: "one that starts while it runs", step: 2, want: want{next: []string{"background", "after"}, followed: true}},
		{name: "one that starts after it", step: 3},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var next []string
			_, after := place.After(tt.step)
			for _, s := range after {
				next = append(next, s.ID)
			}
			assert.Equal(t, tt.want, want{next: next, followed: place.Followed(tt.step)})
		})
	}
}

func TestPlaceInOrder(t *testing.T) {
	t.Parallel()
	beside := func(id string, n int) model.Step { return model.Step{ID: id, Plumber: model.StepFacts{RunsBeside: n}} }
	inner := []model.Step{beside("inner background", 1), beside("inner", 0)}
	type want struct {
		steps []string
		first int
	}
	tests := []struct {
		name  string
		place Place
		want  want
	}{
		{name: "a job", place: Place{Steps: []model.Step{beside("a", 2), beside("b", 0), beside("c", 0)}}, want: want{steps: []string{"a 0-2", "b 1-1", "c 2-2"}}},
		{
			name: "an action", place: Place{Steps: inner, step: 1, caller: &Place{Steps: []model.Step{beside("before", 1), beside("call", 0), beside("after", 0)}}},
			want: want{steps: []string{"before 0-2", "inner background 1-2", "inner 2-2", "after 3-3"}, first: 1},
		},
		{
			name: "an action that is canceled", place: Place{Steps: inner, caller: &Place{Steps: []model.Step{{ID: "call", Plumber: model.StepFacts{Canceled: true}}, beside("after", 0)}}},
			want: want{steps: []string{"inner background canceled 0-1", "inner canceled 1-1", "after 2-2"}},
		},
		{
			name: "an action that others run beside", place: Place{Steps: inner, step: 0, caller: &Place{Steps: []model.Step{beside("call", 1), beside("beside", 0), beside("after", 0)}}},
			want: want{steps: []string{"inner background 0-1 {2 2}", "inner 1-1 {2 2}", "beside 2-2", "after 3-3"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			steps, first := tt.place.inOrder()
			var got []string
			for _, s := range steps {
				if s.Plumber.Canceled {
					s.ID += " canceled"
				}
				got = append(got, strings.TrimSpace(fmt.Sprintf("%s %d-%d %s", s.ID, s.Index, s.Until, strings.Trim(fmt.Sprint(s.Later), "[]"))))
			}
			assert.Equal(t, tt.want, want{steps: got, first: first})
		})
	}
}
