package workflow

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/trace"
	"github.com/getplumber/plumber/v1/internal/report"
)

func checkoutStep(line int, ref string) model.Step {
	return model.Step{Plumber: model.StepFacts{Line: line}, Uses: "actions/checkout@v6", With: map[string]model.Scalar{"ref": {Value: ref}}}
}

func TestCheckoutsOf(t *testing.T) {
	t.Parallel()
	source := func(ref string) []trace.Source { return []trace.Source{{Ref: ref, Conditions: []string{}}} }
	type want struct {
		checkouts []checkout
		degraded  []report.Degradation
	}
	tests := []struct {
		name string
		doc  *document.Document
		want want
	}{
		{name: "none", doc: &document.Document{}, want: want{checkouts: []checkout{}}},
		{
			name: "of the workflows and of an imported action, those with a ref",
			doc: &document.Document{
				Workflows: []*model.Workflow{{
					Plumber: model.File{Path: "ci.yml"}, On: model.On{"workflow_run": {Workflows: []string{"CI"}}},
					Jobs: []model.Job{{ID: "a", If: "job", Steps: []model.Step{
						checkoutStep(3, "${{ github.sha }}"), {Uses: "actions/checkout@v6"}, {Uses: "acme/co@v1", If: "step"},
					}}},
				}},
				Imports: document.Imports{Actions: []*model.Action{{
					Plumber: model.File{Path: "co", Reference: model.Reference{Owner: "acme", Repo: "co", Ref: "v1"}}, Runs: model.Runs{Steps: []model.Step{checkoutStep(9, "main")}},
				}}},
			},
			want: want{checkouts: []checkout{
				{
					File: "ci.yml", Line: 3, Job: "a", Refs: source("github.sha"), Conditions: []string{"job"},
					Runs: []run{{Events: []string{"workflow_run"}, Workflows: []string{"CI"}, Conditions: []string{}}},
				},
				{
					File: "co", Line: 9, Refs: source("main"), Conditions: []string{},
					Runs: []run{{Events: []string{"workflow_run"}, Workflows: []string{"CI"}, Conditions: []string{"job", "step"}}},
				},
			}},
		},
		{
			name: "a ref that can't be followed to the end",
			doc: &document.Document{Workflows: []*model.Workflow{{
				Plumber: model.File{Path: "ci.yml"}, Jobs: []model.Job{{ID: "a", Steps: []model.Step{checkoutStep(3, "${{ "+strings.Repeat("(", 100)+" }}")}}},
			}}},
			want: want{
				checkouts: []checkout{{File: "ci.yml", Line: 3, Job: "a", Refs: source(strings.Repeat("(", 100)), Conditions: []string{}, Runs: []run{}}},
				degraded:  []report.Degradation{{Subject: "the ref of the checkout at ci.yml:3", Reason: "an expression is nested more than 64 levels deep"}},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tt.doc.Degraded = &analyzer.Degraded{}
			assert.Equal(t, tt.want.checkouts, checkoutsOf(tt.doc))
			assert.Equal(t, tt.want.degraded, tt.doc.Degraded.List())
		})
	}
}

func TestCheckoutRef(t *testing.T) {
	t.Parallel()
	with := map[string]model.Scalar{"Ref": {Value: "main"}, "path": {Value: "x"}}
	type want struct {
		ref string
	}
	tests := []struct {
		name string
		step model.Step
		want want
	}{
		{name: "actions/checkout, in any case", step: model.Step{Uses: "Actions/Checkout@v6", With: with}, want: want{ref: "main"}},
		{name: "with no ref", step: model.Step{Uses: "actions/checkout@v6", With: map[string]model.Scalar{"path": {Value: "x"}}}},
		{name: "another action", step: model.Step{Uses: "acme/checkout@v6", With: with}},
		{name: "a script", step: model.Step{Run: model.Scalar{Value: "echo"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.ref, checkoutRef(tt.step, model.Reference{}))
		})
	}
}

func TestRefs(t *testing.T) {
	t.Parallel()
	sha := trace.Source{Ref: "github.sha", Conditions: []string{}}
	type want struct {
		refs []trace.Source
	}
	tests := []struct {
		name    string
		written string
		sources []trace.Source
		want    want
	}{
		{name: "one reference, once", written: "${{ github.sha }}", sources: []trace.Source{sha}, want: want{refs: []trace.Source{sha}}},
		{
			name: "what is written, then where it comes from", written: "${{ env.SHA }}", sources: []trace.Source{sha},
			want: want{refs: []trace.Source{{Ref: "env.SHA", Conditions: []string{}}, sha}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.refs, refs(tt.written, tt.sources))
		})
	}
}

func TestRunsOf(t *testing.T) {
	t.Parallel()
	type want struct {
		runs []run
	}
	tests := []struct {
		name string
		runs []document.Run
		want want
	}{
		{name: "none", want: want{runs: []run{}}},
		{
			name: "one",
			runs: []document.Run{{Workflow: &model.Workflow{On: model.On{"push": {}}}, Conditions: []string{"x"}}},
			want: want{runs: []run{{Events: []string{"push"}, Workflows: []string{}, Conditions: []string{"x"}}}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.runs, runsOf(tt.runs))
		})
	}
}
