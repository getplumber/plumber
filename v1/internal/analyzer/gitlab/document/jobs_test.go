package document

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
)

func TestJobOriginOf(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		job  model.Job
		want JobOrigin
	}{
		{
			name: "a job of an include, with the keys the project redefines",
			job:  model.Job{Name: "sast", Plumber: model.JobFacts{File: "ci/a.yml", Line: 3, Origin: "template", Include: "Jobs/SAST.gitlab-ci.yml", Overrides: []string{"rules"}}},
			want: JobOrigin{Name: "sast", File: "ci/a.yml", Line: 3, Origin: "template", Include: "Jobs/SAST.gitlab-ci.yml", Overrides: []string{"rules"}},
		},
		{
			name: "a hardcoded job redefines nothing",
			job:  model.Job{Name: "build", Plumber: model.JobFacts{File: ".gitlab-ci.yml", Line: 1, Origin: "hardcoded"}},
			want: JobOrigin{Name: "build", File: ".gitlab-ci.yml", Line: 1, Origin: "hardcoded", Overrides: []string{}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, JobOriginOf(tt.job))
		})
	}
}
