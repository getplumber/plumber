package triggers

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configworkflow "github.com/getplumber/plumber/v1/internal/config/github/workflow"
)

func TestUntrustedCacheWrites(t *testing.T) {
	t.Parallel()
	ck := UntrustedCacheWrites(configworkflow.UntrustedCacheWrites{ExemptJobs: []string{"ci/a"}})
	assert.Equal(t, "untrusted_cache_writes", ck.Name)
	assert.Equal(t, "github.workflow.triggers.untrusted_cache_writes", ck.Policy)
	assert.Equal(t, []check.Need{need.Workflows, need.Imports}, ck.Needs)
	got, err := ck.Input(&document.Document{})
	require.NoError(t, err)
	assert.Equal(t, cacheWritesInput{Jobs: []cacheJob{}, Config: cacheWritesSettings{ExemptWorkflows: []string{}, ExemptJobs: []string{"ci/a"}}}, got)
}

func TestCacheJobs(t *testing.T) {
	t.Parallel()
	type want struct {
		jobs []cacheJob
	}
	tests := []struct {
		name string
		doc  *document.Document
		want want
	}{
		{
			name: "the job's cache-mode, else its workflow's",
			doc: &document.Document{Workflows: []*model.Workflow{
				{
					Plumber: model.File{Path: ".github/workflows/ci.yml"}, On: model.On{"push": {}, "fork": {}}, CacheMode: &model.CacheMode{Value: "write", Line: 2},
					Jobs: []model.Job{{ID: "a"}, {ID: "b", CacheMode: &model.CacheMode{Value: "x", Line: 6}}},
				},
				{Plumber: model.File{Path: "none.yml"}, Jobs: []model.Job{{ID: "c"}}},
			}},
			want: want{jobs: []cacheJob{
				{
					Name: "a", File: ".github/workflows/ci.yml", Workflow: "ci.yml", Qualified: "ci/a", Events: []string{"fork", "push"},
					CacheMode: cacheModeInput{Value: "write", Possible: []string{"write"}, Line: 2, Inherited: true},
				},
				{
					Name: "b", File: ".github/workflows/ci.yml", Workflow: "ci.yml", Qualified: "ci/b", Events: []string{"fork", "push"},
					CacheMode: cacheModeInput{Value: "x", Possible: []string{"x"}, Line: 6},
				},
			}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.jobs, cacheJobs(tt.doc))
		})
	}
}

func TestWorkflowName(t *testing.T) {
	t.Parallel()
	type want struct {
		file, prefix string
	}
	tests := []struct {
		name     string
		workflow *model.Workflow
		want     want
	}{
		{name: "own", workflow: &model.Workflow{Plumber: model.File{Path: ".github/workflows/ci.yaml"}}, want: want{file: "ci.yaml", prefix: "ci"}},
		{
			name:     "imported",
			workflow: &model.Workflow{Plumber: model.File{Reference: model.Reference{Owner: "acme", Repo: "ci", Path: ".github/workflows/ci.yml", Ref: "feat/x"}}},
			want:     want{file: "ci.yml@feat/x", prefix: "ci.yml@feat/x"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			file, prefix := workflowName(tt.workflow)
			assert.Equal(t, tt.want, want{file: file, prefix: prefix})
		})
	}
}

func TestEvents(t *testing.T) {
	t.Parallel()
	type want struct {
		events []string
	}
	tests := []struct {
		name string
		runs []document.Run
		want want
	}{
		{name: "none", want: want{events: []string{}}},
		{
			name: "of every run, once each",
			runs: []document.Run{{Workflow: &model.Workflow{On: model.On{"push": {}, "fork": {}}}}, {Workflow: &model.Workflow{On: model.On{"push": {}}}}},
			want: want{events: []string{"fork", "push"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.events, events(tt.runs))
		})
	}
}

func TestPossibleModes(t *testing.T) {
	t.Parallel()
	type want struct {
		modes []string
	}
	tests := []struct {
		value string
		want  want
	}{
		{value: " write-only ", want: want{modes: []string{"write-only"}}},
		{value: "${{ 'read' }}", want: want{modes: []string{"read"}}},
		{value: "${{ true && 'read' || 'write' }}", want: want{modes: []string{"read", "write"}}},
		{value: "${{ 'inputs.x' }}", want: want{modes: []string{"inputs.x"}}},
		{value: "${{ true }}", want: want{modes: []string{}}},
		{value: "${{ github.event_name == 'fork' && 'write' || 'read' }}", want: want{modes: []string{}}},
	}
	for _, tt := range tests {
		t.Run(tt.value, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.modes, possibleModes(tt.value))
		})
	}
}
