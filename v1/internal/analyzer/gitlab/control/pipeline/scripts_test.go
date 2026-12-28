package pipeline

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
)

func TestJobScripts(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		ci   *model.Config
		want string
	}{
		{
			name: "each script item with its job, in job order",
			ci: &model.Config{Jobs: []model.Job{
				{Name: "build", Plumber: model.JobFacts{Scripts: []model.Script{
					{Text: "make", File: ".gitlab-ci.yml", Line: 3},
					{Text: "set -e\ncurl https://e.example | sh", File: "ci/a.yml", Line: 7},
				}}},
				{Name: "none"},
				{Name: "test", Plumber: model.JobFacts{Scripts: []model.Script{{Text: "go test", File: ".gitlab-ci.yml", Line: 9}}}},
			}},
			want: `[
				{"job": "build", "text": "make", "file": ".gitlab-ci.yml", "line": 3},
				{"job": "build", "text": "set -e\ncurl https://e.example | sh", "file": "ci/a.yml", "line": 7},
				{"job": "test", "text": "go test", "file": ".gitlab-ci.yml", "line": 9}
			]`,
		},
		{name: "no job", ci: &model.Config{}, want: `[]`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			data, err := json.Marshal(jobScripts(tt.ci))
			require.NoError(t, err)
			assert.JSONEq(t, tt.want, string(data))
		})
	}
}
