package run

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/trace"
	"github.com/getplumber/plumber/v1/internal/check"
	configworkflow "github.com/getplumber/plumber/v1/pkg/config/github/workflow"
)

func TestScriptInjection(t *testing.T) {
	t.Parallel()
	ck := ScriptInjection(configworkflow.ScriptInjection{})
	assert.Equal(t, "script_injection", ck.Name)
	assert.Equal(t, "github.workflow.run.script_injection", ck.Policy)
	assert.Equal(t, []check.Need{need.Workflows, need.Imports}, ck.Needs)
	got, err := ck.Input(&document.Document{})
	require.NoError(t, err)
	assert.Equal(t, scriptInjectionInput{Lines: []scriptLine{}, Events: map[string][]string{}}, got)
}

func TestScriptLines(t *testing.T) {
	t.Parallel()
	doc := func(run string) *document.Document {
		return &document.Document{Workflows: []*model.Workflow{{
			Plumber: model.File{Path: "ci.yml"}, On: model.On{"push": {}}, Jobs: []model.Job{{ID: "a", Steps: []model.Step{{Run: model.Scalar{Value: run, Line: 5, Literal: true}}}}},
		}}}
	}
	type want struct {
		lines []scriptLine
	}
	tests := []struct {
		name string
		doc  *document.Document
		want want
	}{
		{name: "no expression", doc: doc("echo"), want: want{lines: []scriptLine{}}},
		{
			name: "one entry per line",
			doc:  doc("echo ${{ a.b }} ${{ 'x' }}\necho ${{ c.d }}"),
			want: want{lines: []scriptLine{
				{File: "ci.yml", Line: 5, Job: "a", Expressions: []scriptExpression{
					{Text: "${{ a.b }}", Sources: []trace.Source{{Ref: "a.b", Conditions: []string{}}}}, {Text: "${{ 'x' }}", Sources: []trace.Source{}},
				}},
				{File: "ci.yml", Line: 6, Job: "a", Expressions: []scriptExpression{
					{Text: "${{ c.d }}", Sources: []trace.Source{{Ref: "c.d", Conditions: []string{}}}},
				}},
			}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.lines, scriptLines(tt.doc))
		})
	}
}
