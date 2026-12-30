package dataflow

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/report"
)

func TestSteps(t *testing.T) {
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
			for tracer, step := range Steps(doc) {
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
			NotFollowed(doc, "x", tt.limit)
			assert.Equal(t, tt.want.degraded, doc.Degraded.List())
		})
	}
}
