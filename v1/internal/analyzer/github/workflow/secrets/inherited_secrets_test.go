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

func TestInheritedSecrets(t *testing.T) {
	t.Parallel()
	ck := InheritedSecrets(configworkflow.InheritedSecrets{})
	assert.Equal(t, "inherited_secrets", ck.Name)
	assert.Equal(t, "github.workflow.secrets.inherited_secrets", ck.Policy)
	assert.Equal(t, []check.Need{need.Workflows, need.Imports}, ck.Needs)
	got, err := ck.Input(&document.Document{})
	require.NoError(t, err)
	assert.Equal(t, inheritedInput{Calls: []workflowCall{}}, got)
}

func TestWorkflowCalls(t *testing.T) {
	t.Parallel()
	const uses = "acme/ci/.github/workflows/w.yml@v1"
	inherit := &model.Secrets{Inherit: model.Scalar{Value: "inherit", Line: 4}}
	doc := func(job model.Job) *document.Document {
		return &document.Document{Workflows: []*model.Workflow{{Plumber: model.File{Path: "ci.yml"}, Jobs: []model.Job{job}}}, Degraded: &analyzer.Degraded{}}
	}
	type want struct {
		calls    []workflowCall
		degraded []report.Degradation
	}
	tests := []struct {
		name string
		doc  *document.Document
		want want
	}{
		{name: "every secret", doc: doc(model.Job{ID: "a", Uses: uses, Secrets: inherit}), want: want{calls: []workflowCall{{File: "ci.yml", Line: 4, Job: "a", Uses: uses, Secrets: "inherit"}}}},
		{name: "by name", doc: doc(model.Job{ID: "a", Uses: uses, Secrets: &model.Secrets{}}), want: want{calls: []workflowCall{{File: "ci.yml", Job: "a", Uses: uses}}}},
		{name: "no secret", doc: doc(model.Job{Uses: uses}), want: want{calls: []workflowCall{}}},
		{name: "not a call", doc: doc(model.Job{Secrets: inherit}), want: want{calls: []workflowCall{}}},
		{
			name: "too many", doc: doc(model.Job{Uses: strings.Repeat("a", document.MaxFileText+1), Secrets: inherit}),
			want: want{calls: []workflowCall{}, degraded: []report.Degradation{{Subject: "the calls of ci.yml", Reason: "the file has too many of them"}}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := want{calls: workflowCalls(tt.doc)}
			got.degraded = tt.doc.Degraded.List()
			assert.Equal(t, tt.want, got)
		})
	}
}
