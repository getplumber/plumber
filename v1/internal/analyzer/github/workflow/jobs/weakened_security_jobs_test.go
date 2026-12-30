package jobs

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configworkflow "github.com/getplumber/plumber/v1/internal/config/github/workflow"
	"github.com/getplumber/plumber/v1/internal/config/setting"
)

func TestWeakenedSecurityJobs(t *testing.T) {
	t.Parallel()
	ck := WeakenedSecurityJobs(configworkflow.WeakenedSecurityJobs{
		SecurityJobPatterns: []string{"*scan*"}, AllowFailureMustBeFalse: setting.Toggle{Enabled: true},
	})
	assert.Equal(t, "weakened_security_jobs", ck.Name)
	assert.Equal(t, "github.workflow.jobs.weakened_security_jobs", ck.Policy)
	assert.Equal(t, []check.Need{need.Workflows, need.Imports}, ck.Needs)
	got, err := ck.Input(&document.Document{})
	require.NoError(t, err)
	assert.Equal(t, weakenedJobsInput{
		Jobs: []failingJob{}, Config: weakenedJobsSettings{SecurityJobPatterns: []string{"*scan*"}, AllowFailureMustBeFalse: true},
	}, got)
}

func TestFailingJobs(t *testing.T) {
	t.Parallel()
	type want struct {
		jobs []failingJob
	}
	tests := []struct {
		name string
		path string
		want want
	}{
		{
			name: "of the repository", path: ".github/workflows/codeql.yml",
			want: want{jobs: []failingJob{{
				File: ".github/workflows/codeql.yml", Line: 5, ID: "analyze", Workflow: "codeql", ContinueOnError: "true",
			}}},
		},
		{
			name: "of an import", path: "https://github.com/acme/ci/blob/v1/.github/workflows/scan.yaml",
			want: want{jobs: []failingJob{{
				File: "https://github.com/acme/ci/blob/v1/.github/workflows/scan.yaml", Line: 5, ID: "analyze", Workflow: "scan", ContinueOnError: "true",
			}}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			jobs := []model.Job{{ID: "lint"}, {ID: "analyze", ContinueOnError: model.Scalar{Value: "true", Line: 5}}}
			assert.Equal(t, tt.want.jobs, failingJobs(&document.Document{Workflows: []*model.Workflow{{Plumber: model.File{Path: tt.path}, Jobs: jobs}}}))
		})
	}
}
