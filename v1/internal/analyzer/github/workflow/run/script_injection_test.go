package run

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/dataflow"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	configworkflow "github.com/getplumber/plumber/v1/internal/config/github/workflow"
)

func TestScriptInjection(t *testing.T) {
	t.Parallel()
	ck := ScriptInjection(configworkflow.ScriptInjection{})
	assert.Equal(t, "script_injection", ck.Name)
	assert.Equal(t, "github.workflow.run.script_injection", ck.Policy)
	assert.Equal(t, need.WithPaths(need.Workflows, need.Imports), ck.Needs)
	got, err := ck.Input(&document.Document{})
	require.NoError(t, err)
	assert.Equal(t, scriptInjectionInput{Lines: []scriptLine{}}, got)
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
			name: "the script of github-script",
			doc: &document.Document{Workflows: []*model.Workflow{{Plumber: model.File{Path: "ci.yml"}, Jobs: []model.Job{{ID: "a", Steps: []model.Step{{
				Uses: "actions/github-script@v8", With: map[string]model.Scalar{"script": {Value: "f()\ng(${{ toJSON(a.b) }})", Line: 8, Literal: true}},
			}}}}}}},
			want: want{lines: []scriptLine{{File: "ci.yml", Line: 9, Job: "a", Expressions: []scriptExpression{
				{Text: "${{ toJSON(a.b) }}", SafeAs: dataflow.JSONLiteral, Sources: []dataflow.Source{{Ref: "a.b", Conditions: []string{}, Transforms: dataflow.InJSON | dataflow.JSONLiteral, Events: []string{}}}},
			}}}},
		},
		{
			name: "one entry per line",
			doc:  doc("echo ${{ a.b }} ${{ 'x' }}\necho ${{ c.d }}"),
			want: want{lines: []scriptLine{
				{File: "ci.yml", Line: 5, Job: "a", Expressions: []scriptExpression{
					{Text: "${{ a.b }}", Sources: []dataflow.Source{{Ref: "a.b", Conditions: []string{}, Events: []string{"push"}}}}, {Text: "${{ 'x' }}", Sources: []dataflow.Source{}},
				}},
				{File: "ci.yml", Line: 6, Job: "a", Expressions: []scriptExpression{
					{Text: "${{ c.d }}", Sources: []dataflow.Source{{Ref: "c.d", Conditions: []string{}, Events: []string{"push"}}}},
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
