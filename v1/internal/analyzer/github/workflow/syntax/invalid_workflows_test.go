package syntax

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configworkflow "github.com/getplumber/plumber/v1/internal/config/github/workflow"
)

func TestInvalidWorkflows(t *testing.T) {
	t.Parallel()
	ck := InvalidWorkflows(configworkflow.InvalidWorkflows{})
	assert.Equal(t, "invalid_workflows", ck.Name)
	assert.Equal(t, "github.workflow.syntax.invalid_workflows", ck.Policy)
	assert.Equal(t, []check.Need{need.Workflows}, ck.Needs)
	type want struct {
		workflows []invalidWorkflow
	}
	tests := []struct {
		name    string
		invalid []document.InvalidFile
		want    want
	}{
		{
			name:    "one file",
			invalid: []document.InvalidFile{{Path: "ci.yml", Err: errors.New("yaml: boom")}},
			want:    want{workflows: []invalidWorkflow{{File: "ci.yml", Error: "yaml: boom"}}},
		},
		{name: "none is an empty list, not null", want: want{workflows: []invalidWorkflow{}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := ck.Input(&document.Document{Invalid: tt.invalid})
			require.NoError(t, err)
			assert.Equal(t, invalidInput{Workflows: tt.want.workflows}, got)
		})
	}
}
