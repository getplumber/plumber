package document

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
)

func TestDocumentHosts(t *testing.T) {
	t.Parallel()
	type want struct {
		hosts    []string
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
			want: want{hosts: []string{"ci.yml/build if=[] secrets=[A:2 B:10 C:5 D:6] permissions=[] places=[ci.yml build []]"}},
		},
		{
			name:  "every secret",
			files: map[string]string{"ci.yml": "on: issues\njobs:\n  build:\n    env: {ALL: \"${{ toJSON(secrets) }}\"}\n"},
			want:  want{hosts: []string{"ci.yml/build if=[] secrets=[*:4] permissions=[] places=[ci.yml build []]"}},
		},
		{
			name: "the actions a job runs, one inside the other, with their conditions",
			files: map[string]string{
				"ci.yml": "on: issues\npermissions: write-all\njobs:\n  build:\n    if: job\n    steps:\n      - uses: ./a\n        if: step\n",
			},
			actions: map[string]string{"a": "runs:\n  using: composite\n  steps:\n    - uses: ./b\n      if: inner\n", "b": "runs:\n  using: composite\n  steps:\n    - uses: ./a\n"},
			want:    want{hosts: []string{"ci.yml/build if=[job] secrets=[] permissions=[*:write:2] places=[ci.yml build [] a/action.yml  [step] b/action.yml  [step inner]]"}},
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
			want: want{hosts: []string{
				"called.yml/run if=[a b] secrets=[REAL:6] permissions=[contents:write:5] places=[called.yml run []]",
				"called.yml/run if=[b] secrets=[KEY:6] permissions=[contents:write:5] places=[called.yml run []]",
				"called.yml/run if=[b] secrets=[] permissions=[contents:write:5] places=[called.yml run []]",
			}},
		},
		{
			name: "a called workflow that reads every secret, with the permissions of its caller",
			files: map[string]string{
				"ci.yml":     "on: issues\njobs:\n  call:\n    permissions: {packages: write}\n    uses: ./.github/workflows/called.yml\n    secrets: {KEY: \"${{ secrets.REAL }}\"}\n",
				"called.yml": "on: workflow_call\njobs:\n  run:\n    env: {K: \"${{ toJSON(secrets) }}\"}\n",
			},
			want: want{hosts: []string{"called.yml/run if=[] secrets=[REAL:4] permissions=[packages:write:4] places=[called.yml run []]"}},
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
			hosts := doc.Hosts()
			assert.Len(t, doc.Degraded.List(), tt.want.degraded)
			if tt.want.degraded > 0 {
				return
			}
			var got []string
			for _, h := range hosts {
				got = append(got, describe(h))
			}
			assert.ElementsMatch(t, tt.want.hosts, got)
		})
	}
}

func nested() map[string]string {
	out := map[string]string{}
	for i := range maxHostDepth {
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

func describe(h Host) string {
	short := func(path string) string { return path[len(model.WorkflowsDir)+1:] }
	secrets, permissions, places := []string{}, []string{}, []string{}
	for _, s := range h.Secrets {
		secrets = append(secrets, fmt.Sprintf("%s:%d", s.Name, s.Line))
	}
	for _, p := range h.Permissions {
		permissions = append(permissions, fmt.Sprintf("%s:%s:%d", p.Scope, p.Level, p.Line))
	}
	for i, p := range h.Places {
		file := p.File
		if i == 0 {
			file = short(file)
		}
		places = append(places, fmt.Sprintf("%s %s %v", file, p.Job, p.Conditions))
	}
	return fmt.Sprintf("%s/%s if=%v secrets=%v permissions=%v places=%v", short(h.Workflow.Plumber.Path), h.Job.ID, h.Conditions, secrets, permissions, places)
}

func TestPlaceConditionsAt(t *testing.T) {
	t.Parallel()
	place := Place{Conditions: []string{"action"}, Steps: []model.Step{
		{Plumber: model.StepFacts{Line: 3}, If: "first"}, {Plumber: model.StepFacts{Line: 7}},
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
		{name: "before the steps", line: 1, want: want{conditions: []string{"action"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.conditions, place.ConditionsAt(tt.line))
		})
	}
}
