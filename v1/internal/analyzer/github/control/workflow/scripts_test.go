package workflow

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/report"
)

func TestTracedSteps(t *testing.T) {
	t.Parallel()
	steps := func(lines ...int) []model.Job {
		var out []model.Step
		for _, l := range lines {
			out = append(out, model.Step{Plumber: model.StepFacts{Line: l}})
		}
		return []model.Job{{Steps: out}}
	}
	doc := &document.Document{Workflows: []*model.Workflow{{Plumber: model.File{Path: "a"}, Jobs: steps(1, 2)}, {Plumber: model.File{Path: "b"}, Jobs: steps(3)}}}
	type want struct {
		steps   []string
		tracers int
	}
	tests := []struct {
		name string
		stop int
		want want
	}{
		{name: "one tracer per file", stop: 9, want: want{steps: []string{"a:1", "a:2", "b:3"}, tracers: 2}},
		{name: "stopped early", stop: 1, want: want{steps: []string{"a:1"}, tracers: 1}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var got want
			tracers := map[any]bool{}
			for tracer, step := range tracedSteps(doc) {
				got.steps = append(got.steps, fmt.Sprintf("%s:%d", step.Workflow.Plumber.Path, step.Plumber.Line))
				tracers[tracer] = true
				if len(got.steps) == tt.stop {
					break
				}
			}
			got.tracers = len(tracers)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestNotFollowed(t *testing.T) {
	t.Parallel()
	type want struct {
		degraded []report.Degradation
	}
	tests := []struct {
		name  string
		limit string
		want  want
	}{
		{name: "no limit"},
		{name: "a limit", limit: "too long", want: want{degraded: []report.Degradation{{Subject: "x", Reason: "too long"}}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			doc := &document.Document{Degraded: &analyzer.Degraded{}}
			notFollowed(doc, "x", tt.limit)
			assert.Equal(t, tt.want.degraded, doc.Degraded.List())
		})
	}
}

func TestFileEvents(t *testing.T) {
	t.Parallel()
	const dir = ".github/workflows/"
	call := func(uses string) []model.Job { return []model.Job{{Uses: uses}} }
	type want struct {
		events map[string][]string
	}
	tests := []struct {
		name string
		doc  *document.Document
		want want
	}{
		{name: "none", doc: &document.Document{}, want: want{events: map[string][]string{}}},
		{
			name: "own workflows keep their events, and an import has those of its callers",
			doc: &document.Document{
				Workflows: []*model.Workflow{
					{Plumber: model.File{Path: dir + "a.yml"}, On: model.On{"push": {}, "issues": {}}, Jobs: call("acme/ci/" + dir + "r.yml@v1")},
					{Plumber: model.File{Path: dir + "b.yml"}, On: model.On{"push": {}, "fork": {}, "workflow_call": {}}, Jobs: call("acme/ci/" + dir + "r.yml@v1")},
					{Plumber: model.File{Path: dir + "c.yml"}, On: model.On{"workflow_call": {}}},
				},
				Imports: document.Imports{Workflows: []*model.Workflow{{
					Plumber: model.File{Path: "r", Reference: model.Reference{Owner: "acme", Repo: "ci", Path: dir + "r.yml", Ref: "v1"}}, On: model.On{"workflow_call": {}},
				}}},
			},
			want: want{events: map[string][]string{
				dir + "a.yml": {"issues", "push"}, dir + "b.yml": {"fork", "push", "workflow_call"}, dir + "c.yml": {"workflow_call"}, "r": {"fork", "issues", "push", "workflow_call"},
			}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.events, fileEvents(tt.doc))
		})
	}
}
