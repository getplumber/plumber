package secrets

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configworkflow "github.com/getplumber/plumber/v1/internal/config/github/workflow"
	"github.com/getplumber/plumber/v1/internal/report"
)

func TestExportedContext(t *testing.T) {
	t.Parallel()
	ck := ExportedContext(configworkflow.ExportedContext{})
	assert.Equal(t, "exported_context", ck.Name)
	assert.Equal(t, "github.workflow.secrets.exported_context", ck.Policy)
	assert.Equal(t, []check.Need{need.Workflows, need.Imports}, ck.Needs)
	got, err := ck.Input(&document.Document{})
	require.NoError(t, err)
	assert.Equal(t, exportedInput{Expressions: []located{}}, got)
}

func TestExpressions(t *testing.T) {
	t.Parallel()
	values := func(line int, texts ...string) map[string]model.Scalar {
		out := map[string]model.Scalar{}
		for i, text := range texts {
			out[string(rune('a'+i))] = model.Scalar{Value: text, Line: line}
		}
		return out
	}
	doc := func(w model.Workflow) *document.Document {
		w.Plumber.Path = "ci.yml"
		return &document.Document{Workflows: []*model.Workflow{&w}, Degraded: &analyzer.Degraded{}}
	}
	at := func(line int, job, text string) located {
		return located{File: "ci.yml", Line: line, Job: job, Text: text}
	}
	type want struct {
		expressions []located
		degraded    []report.Degradation
	}
	tests := []struct {
		name string
		doc  *document.Document
		want want
	}{
		{
			name: "of a workflow and its jobs",
			doc: doc(model.Workflow{Env: values(2, "${{ a }}"), Jobs: []model.Job{{
				ID: "j", Env: values(4, "${{ b }}"), Outputs: values(5, "${{ c }}"), With: values(6, "${{ d }}"), Secrets: &model.Secrets{Named: values(7, "${{ e }}")},
			}}}),
			want: want{expressions: []located{at(2, "", "${{ a }}"), at(4, "j", "${{ b }}"), at(5, "j", "${{ c }}"), at(6, "j", "${{ d }}"), at(7, "j", "${{ e }}")}},
		},
		{
			name: "of a step, on their own lines",
			doc: doc(model.Workflow{Jobs: []model.Job{{ID: "j", Steps: []model.Step{{
				Run: model.Scalar{Value: "set -e\necho ${{\n  a }}", Line: 5, Literal: true}, Env: values(8, "x", "${{ b }}"), With: values(9, "${{ c }}"),
			}}}}}),
			want: want{expressions: []located{at(6, "j", "${{ a }}"), at(8, "j", "${{ b }}"), at(9, "j", "${{ c }}")}},
		},
		{
			name: "once per job for a text that an alias repeats",
			doc:  doc(model.Workflow{Jobs: []model.Job{{ID: "j", Env: values(4, "${{ a }}"), With: values(4, "${{ a }}")}, {ID: "k", Env: values(4, "${{ a }}")}}}),
			want: want{expressions: []located{at(4, "j", "${{ a }}"), at(4, "k", "${{ a }}")}},
		},
		{
			name: "too many",
			doc:  doc(model.Workflow{Env: values(2, strings.Repeat("${{ a }}", 1<<18), "${{ b }}")}),
			want: want{expressions: []located{}, degraded: []report.Degradation{{Subject: "the expressions of ci.yml", Reason: "the file has too many of them"}}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := want{expressions: expressions(tt.doc)}
			got.degraded = tt.doc.Degraded.List()
			assert.Equal(t, tt.want, got)
		})
	}
}
