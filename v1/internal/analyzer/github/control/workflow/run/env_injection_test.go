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

func TestEnvInjection(t *testing.T) {
	t.Parallel()
	ck := EnvInjection(configworkflow.EnvInjection{})
	assert.Equal(t, "env_injection", ck.Name)
	assert.Equal(t, "github.workflow.run.env_injection", ck.Policy)
	assert.Equal(t, []check.Need{need.Workflows, need.Imports}, ck.Needs)
	got, err := ck.Input(&document.Document{})
	require.NoError(t, err)
	assert.Equal(t, envInjectionInput{Writes: []envWrite{}, Events: map[string][]string{}}, got)
}

func TestEnvWrites(t *testing.T) {
	t.Parallel()
	doc := func(run string) *document.Document {
		return &document.Document{Workflows: []*model.Workflow{{
			Plumber: model.File{Path: "ci.yml"}, On: model.On{"push": {}}, Jobs: []model.Job{{ID: "a", Steps: []model.Step{{Run: model.Scalar{Value: run, Line: 5, Literal: true}}}}},
		}}}
	}
	type want struct {
		writes []envWrite
	}
	tests := []struct {
		name string
		doc  *document.Document
		want want
	}{
		{name: "no write", doc: doc("echo"), want: want{writes: []envWrite{}}},
		{
			name: "a write",
			doc:  doc("cd x\necho ${{ a.b }} >> $GITHUB_ENV"),
			want: want{writes: []envWrite{{File: "ci.yml", Line: 6, Job: "a", Target: "GITHUB_ENV", Values: []trace.Value{
				{Text: "${{ a.b }}", Inlined: true, Sources: []trace.Source{{Ref: "a.b", Conditions: []string{}}}},
			}}}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.writes, envWrites(tt.doc))
		})
	}
}
