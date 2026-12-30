package env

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

func TestDebugTrace(t *testing.T) {
	t.Parallel()
	ck := DebugTrace(configworkflow.DebugTrace{ForbiddenVariables: []string{"actions_step_debug"}})
	assert.Equal(t, "debug_trace", ck.Name)
	assert.Equal(t, "github.workflow.env.debug_trace", ck.Policy)
	assert.Equal(t, []check.Need{need.Workflows, need.Imports}, ck.Needs)
	got, err := ck.Input(&document.Document{})
	require.NoError(t, err)
	assert.Equal(t, debugTraceInput{
		Variables: []variable{}, Scripts: []document.Script{}, Config: debugTraceSettings{ForbiddenVariables: []string{"ACTIONS_STEP_DEBUG"}},
	}, got)
}

func TestVariables(t *testing.T) {
	t.Parallel()
	at := func(file string, line int, job, scope string) variable {
		return variable{File: file, Line: line, Job: job, Scope: scope, Name: "Debug", Key: "DEBUG", Value: "1"}
	}
	type want struct {
		variables []variable
		degraded  []report.Degradation
	}
	tests := []struct {
		name string
		doc  *document.Document
		want want
	}{
		{
			name: "of the workflow, the job, its steps and the actions",
			doc: &document.Document{
				Workflows: []*model.Workflow{{Plumber: model.File{Path: "ci.yml"}, Env: debug(1, "1"), Jobs: []model.Job{{
					ID: "build", Env: debug(2, "1"), Steps: []model.Step{{Env: debug(3, "1")}, {Uses: "./a"}},
				}}}},
				Imports: document.Imports{Actions: []*model.Action{{
					Plumber: model.File{Path: "a/action.yml", Reference: model.Reference{Path: "a"}}, Runs: model.Runs{Steps: []model.Step{{Env: debug(4, "1")}}},
				}}},
			},
			want: want{variables: []variable{
				at("ci.yml", 1, "", "workflow"), at("ci.yml", 2, "build", ""), at("ci.yml", 3, "build", ""), at("a/action.yml", 4, "", ""),
			}},
		},
		{
			name: "sorted by name, with the key in upper case",
			doc:  &document.Document{Workflows: []*model.Workflow{{Plumber: model.File{Path: "ci.yml"}, Env: map[string]model.Scalar{"b": {Value: "2", Line: 4}, "A": {Value: "1", Line: 5}}}}},
			want: want{variables: []variable{
				{File: "ci.yml", Line: 5, Scope: "workflow", Name: "A", Key: "A", Value: "1"},
				{File: "ci.yml", Line: 4, Scope: "workflow", Name: "b", Key: "B", Value: "2"},
			}},
		},
		{
			name: "too much text",
			doc: &document.Document{
				Workflows: []*model.Workflow{{Plumber: model.File{Path: "ci.yml"}, Env: debug(1, strings.Repeat("a", document.MaxFileText)), Jobs: []model.Job{{ID: "build", Env: debug(2, "1")}}}}, Degraded: &analyzer.Degraded{},
			},
			want: want{variables: []variable{}, degraded: []report.Degradation{{Subject: "the variables of ci.yml", Reason: "the file has too many of them"}}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := want{variables: variables(tt.doc)}
			got.degraded = tt.doc.Degraded.List()
			assert.Equal(t, tt.want, got)
		})
	}
}

func debug(line int, value string) map[string]model.Scalar {
	return map[string]model.Scalar{"Debug": {Value: value, Line: line}}
}
