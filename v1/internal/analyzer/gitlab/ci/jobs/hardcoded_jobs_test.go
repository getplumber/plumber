package jobs

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configgitlab "github.com/getplumber/plumber/v1/internal/config/gitlab"
)

func TestHardcodedJobs(t *testing.T) {
	t.Parallel()
	cfg := configgitlab.Default().CI.Jobs.HardcodedJobs
	ck := HardcodedJobs(cfg)
	assert.Equal(t, "hardcoded_jobs", ck.Name)
	assert.Equal(t, "gitlab.ci.jobs.hardcoded_jobs", ck.Policy)
	assert.Equal(t, []check.Need{need.Pipeline, need.Includes}, ck.Needs)
	doc := &document.Document{CI: &model.Config{}}
	got, err := ck.Input(doc)
	require.NoError(t, err)
	assert.Equal(t, hardcodedJobsOf(doc), got)
}

func TestHardcodedJobsOf(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		ci   *model.Config
		want string
	}{
		{
			name: "every job with its origin",
			ci: &model.Config{Jobs: []model.Job{
				{Name: "build", Plumber: model.JobFacts{File: ".gitlab-ci.yml", Line: 1, Origin: "hardcoded"}},
				{Name: "sast", Plumber: model.JobFacts{File: "https://h/sast.yml", Line: 2, Origin: "template", Include: "Jobs/SAST.gitlab-ci.yml"}},
			}},
			want: `{"jobs": [
				{"name": "build", "file": ".gitlab-ci.yml", "line": 1, "origin": "hardcoded", "include": "", "overrides": [], "in_include": false},
				{"name": "sast", "file": "https://h/sast.yml", "line": 2, "origin": "template", "include": "Jobs/SAST.gitlab-ci.yml", "overrides": [], "in_include": false}
			]}`,
		},
		{name: "no job", ci: &model.Config{}, want: `{"jobs": []}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			data, err := json.Marshal(hardcodedJobsOf(&document.Document{CI: tt.ci}))
			require.NoError(t, err)
			assert.JSONEq(t, tt.want, string(data))
		})
	}
}
