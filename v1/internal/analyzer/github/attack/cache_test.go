package attack

import (
	"cmp"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/finding"
)

func TestCachePaths(t *testing.T) {
	t.Parallel()
	const triage = "on: issues\njobs:\n  a:\n    cache-mode: write\n    steps:\n      - run: x\n"
	const release = "on: push\njobs:\n  b:\n    env: {K: \"${{ secrets.K }}\"}\n    steps:\n      - uses: actions/cache@v4\n      - run: make\n"
	const called = ".github/workflows/label.yml"
	const label = "on: workflow_call\njobs:\n  c:\n    steps:\n      - run: x\n"
	inCalled := finding.Finding{Code: "GH-WORKFLOW-RUN-1", Control: "workflow.run", Check: "script_injection", File: called, Line: 5, Job: "c", Refs: []string{"github.event.issue.title"}}
	text := finding.Finding{Code: "GH-WORKFLOW-RUN-1", Control: "workflow.run", Check: "script_injection", File: "triage.yml", Line: 6, Job: "a", Refs: []string{"github.event.issue.title"}}
	cache := finding.Finding{Code: "GH-WORKFLOW-TRIGGERS-1", Control: "workflow.triggers", Check: "untrusted_cache_writes", File: "triage.yml", Line: 4, Job: "a", Refs: []string{"issues"}}
	tests := []struct {
		name     string
		triage   string
		release  string
		findings []finding.Finding
		want     []string
	}{
		{name: "a job that restores the cache", release: release, findings: []finding.Finding{text, cache}, want: []string{"E Anyone who opens an issue can use K"}},
		{name: "a job that only writes the cache", release: "cache-mode: write-only\n" + release, findings: []finding.Finding{text, cache}},
		{name: "no finding on the cache", release: release, findings: []finding.Finding{text}},
		{name: "no code that runs", release: release, findings: []finding.Finding{cache}},
		{
			name:   "the mode of the caller",
			triage: "on: issues\njobs:\n  a:\n    cache-mode: write\n    uses: ./.github/workflows/label.yml\n", release: release,
			findings: []finding.Finding{inCalled, cache}, want: []string{"E Anyone who opens an issue can use K"},
		},
		{name: "a restore that never runs", release: "on: push\njobs:\n  b:\n    if: github.event_name == 'schedule'\n    env: {K: \"${{ secrets.K }}\"}\n    steps:\n      - uses: actions/cache@v4\n      - run: make\n", findings: []finding.Finding{text, cache}},
		{name: "a job with nothing to reach", release: "on: push\njobs:\n  b:\n    steps:\n      - uses: actions/cache@v4\n      - run: make\n", findings: []finding.Finding{text, cache}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			doc := &document.Document{}
			for name, yaml := range map[string]string{"triage.yml": cmp.Or(tt.triage, triage), "release.yml": tt.release, called: label} {
				w, err := model.Parse(name, []byte(yaml))
				require.NoError(t, err)
				doc.Workflows = append(doc.Workflows, w)
			}
			paths, err := Finder(doc)(t.Context(), tt.findings)
			require.NoError(t, err)
			var got []string
			for _, p := range paths {
				got = append(got, string(p.Grade)+" "+p.Title)
			}
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestEffectiveInputs(t *testing.T) {
	t.Parallel()
	action := &model.Action{
		Inputs:  map[string]model.Input{"Cache": {Default: model.Scalar{Value: "true"}}, "path": {}},
		Plumber: model.File{Reference: model.Reference{Owner: "acme", Repo: "setup", Ref: "v1"}},
	}
	w, err := model.Parse("ci.yml", []byte("on: push\njobs:\n  a:\n    steps:\n      - uses: acme/setup@v1\n"))
	require.NoError(t, err)
	doc := &document.Document{Workflows: []*model.Workflow{w}, Imports: document.Imports{Actions: []*model.Action{action}}}
	type want struct {
		inputs map[string]string
		read   bool
	}
	tests := []struct {
		name string
		step model.Step
		want want
	}{
		{name: "the defaults of the action", step: model.Step{Uses: "acme/setup@v1"}, want: want{inputs: map[string]string{"cache": "true", "path": ""}, read: true}},
		{name: "what the step sets", step: model.Step{Uses: "acme/setup@v1", With: map[string]model.Scalar{"CACHE": {Value: "false"}}}, want: want{inputs: map[string]string{"cache": "false", "path": ""}, read: true}},
		{name: "an action that isn't read", step: model.Step{Uses: "acme/other@v1", With: map[string]model.Scalar{"x": {Value: "1"}}}, want: want{inputs: map[string]string{"x": "1"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			inputs, read := effectiveInputs(doc, tt.step)
			assert.Equal(t, tt.want, want{inputs: inputs, read: read})
		})
	}
}

func TestUsedActions(t *testing.T) {
	t.Parallel()
	const composite = "inputs:\n  cache: {default: \"true\"}\nruns:\n  using: composite\n  steps:\n    - if: inputs.cache == 'true'\n      uses: Swatinem/rust-cache@v2\n    - uses: acme/after@v1\n"
	tests := []struct {
		name string
		with string
		want []string
	}{
		{name: "the default", want: []string{"acme/rust@v1", "Swatinem/rust-cache@v2", "acme/after@v1"}},
		{name: "turned off by the job", with: "        with: {cache: false}\n", want: []string{"acme/rust@v1", "acme/after@v1"}},
		{name: "not known", with: "        with: {cache: \"${{ vars.X }}\"}\n", want: []string{"acme/rust@v1", "Swatinem/rust-cache@v2", "acme/after@v1"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			a, err := model.ParseAction("action.yml", []byte(composite))
			require.NoError(t, err)
			a.Plumber.Reference = model.Reference{Owner: "acme", Repo: "rust", Ref: "v1"}
			w, err := model.Parse("ci.yml", []byte("on: push\njobs:\n  other:\n    steps:\n      - uses: acme/rust@v1\n  a:\n    steps:\n      - uses: acme/rust@v1\n"+tt.with))
			require.NoError(t, err)
			doc := &document.Document{Workflows: []*model.Workflow{w}, Imports: document.Imports{Actions: []*model.Action{a}}}
			var got []string
			for _, used := range usedActions(doc, doc.JobRuns()[1]) {
				got = append(got, used.Uses)
			}
			assert.Equal(t, tt.want, got)
		})
	}
}
