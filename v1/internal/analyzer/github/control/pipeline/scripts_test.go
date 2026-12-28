package pipeline

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/report"
)

func run(line int, text string) model.Step {
	return model.Step{Run: model.Scalar{Value: text, Line: line}}
}

func docOf(steps []model.Step, actions ...*model.Action) *document.Document {
	return &document.Document{
		Workflows: []*model.Workflow{{Plumber: model.File{Path: ".github/workflows/ci.yml"}, Jobs: []model.Job{{ID: "build", Steps: steps}}}},
		Imports:   document.Imports{Actions: actions},
		Degraded:  &analyzer.Degraded{},
	}
}

func TestScripts(t *testing.T) {
	t.Parallel()
	const ci = ".github/workflows/ci.yml"
	type want struct {
		scripts  []script
		degraded []report.Degradation
	}
	tests := []struct {
		name string
		doc  *document.Document
		want want
	}{
		{
			name: "of a job and of an action it uses",
			doc: docOf(
				[]model.Step{{Run: model.Scalar{Value: "a\nb", Line: 4, Literal: true}}, {Uses: "./a"}},
				&model.Action{Plumber: model.File{Path: "a/action.yml", Reference: model.Reference{Path: "a"}}, Runs: model.Runs{Steps: []model.Step{run(7, "c")}}},
			),
			want: want{scripts: []script{
				{File: ci, Line: 4, Job: "build", Text: "a\nb", Literal: true},
				{File: "a/action.yml", Line: 7, Text: "c"},
			}},
		},
		{
			name: "too much text",
			doc:  docOf([]model.Step{run(1, strings.Repeat("a", document.MaxFileText+1))}),
			want: want{scripts: []script{}, degraded: []report.Degradation{{Subject: "the scripts of " + ci, Reason: "the file has too many of them"}}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := want{scripts: scripts(tt.doc)}
			got.degraded = tt.doc.Degraded.List()
			assert.Equal(t, tt.want, got)
		})
	}
}
