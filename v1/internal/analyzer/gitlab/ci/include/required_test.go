package include

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/config/setting"
)

func TestRequiredOf(t *testing.T) {
	t.Parallel()
	ci := &model.Config{
		Plumber: model.ConfigFacts{Path: ".gitlab-ci.yml", HiddenJobs: []model.Job{
			{Name: ".go", Plumber: model.JobFacts{File: "ci/a.yml", Line: 2, Origin: "project", Include: "/go.yml", Overrides: []string{"image"}, InInclude: true}},
		}},
		Includes: []model.IncludeEntry{
			model.NewIncludeEntry("template", "Jobs/SAST.gitlab-ci.yml", ""),
			model.NewIncludeEntry("project", "/go.yml", "templates/go/go@1"),
			model.NewIncludeEntry("component", "gitlab.com/c/sast/sast@1", ""),
		},
		Jobs: []model.Job{
			{Name: "go-build", Plumber: model.JobFacts{File: ".gitlab-ci.yml", Line: 4, Origin: "project", Include: "/go.yml", Overrides: []string{"script"}}},
			{Name: "build", Plumber: model.JobFacts{File: ".gitlab-ci.yml", Line: 12, Origin: "hardcoded"}},
		},
	}
	tests := []struct {
		name       string
		components bool
		req        setting.Required
		want       string
	}{
		{
			name: "the templates and project files, with every name they answer to",
			req:  setting.Required{RequiredGroups: [][]string{{"templates/go/go"}}},
			want: `{
				"file": ".gitlab-ci.yml",
				"includes": [
					{"location": "Jobs/SAST.gitlab-ci.yml", "names": ["Jobs/SAST.gitlab-ci.yml", "Jobs/SAST.gitlab-ci"]},
					{"location": "/go.yml", "names": ["/go.yml", "/go", "templates/go/go"]}
				],
				"jobs": [
					{"name": "go-build", "file": ".gitlab-ci.yml", "line": 4, "origin": "project", "include": "/go.yml", "overrides": ["script"], "in_include": false},
					{"name": ".go", "file": "ci/a.yml", "line": 2, "origin": "project", "include": "/go.yml", "overrides": ["image"], "in_include": true}
				],
				"config": {"required_groups": [["templates/go/go"]]}
			}`,
		},
		{
			name:       "the components, with the groups of an expression",
			components: true,
			req:        setting.Required{Required: "c/sast/sast AND c/go/go"},
			want: `{
				"file": ".gitlab-ci.yml",
				"includes": [{"location": "gitlab.com/c/sast/sast@1", "names": ["c/sast/sast", "gitlab.com/c/sast/sast@1"]}],
				"jobs": [
					{"name": "go-build", "file": ".gitlab-ci.yml", "line": 4, "origin": "project", "include": "/go.yml", "overrides": ["script"], "in_include": false},
					{"name": ".go", "file": "ci/a.yml", "line": 2, "origin": "project", "include": "/go.yml", "overrides": ["image"], "in_include": true}
				],
				"config": {"required_groups": [["c/sast/sast", "c/go/go"]]}
			}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			data, err := json.Marshal(requiredOf(&document.Document{CI: ci}, tt.components, tt.req))
			require.NoError(t, err)
			assert.JSONEq(t, tt.want, string(data))
		})
	}
}
