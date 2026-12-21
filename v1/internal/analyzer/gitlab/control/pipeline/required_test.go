package pipeline

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
)

func TestRequiredOf(t *testing.T) {
	t.Parallel()
	ci := &model.Config{
		Path: ".gitlab-ci.yml",
		Includes: []model.Included{
			{Kind: "template", Location: "Jobs/SAST.gitlab-ci.yml", Path: "Jobs/SAST.gitlab-ci.yml", AltPath: "Jobs/SAST.gitlab-ci"},
			{Kind: "project", Location: "/go.yml", Path: "/go.yml", AltPath: "/go", TemplatePath: "templates/go/go"},
			{Kind: "component", Location: "gitlab.com/c/sast/sast@1", Path: "c/sast/sast"},
		},
		Jobs: []model.Job{
			{Name: "go-build", File: ".gitlab-ci.yml", Line: 4, Origin: "project", Include: "/go.yml", Overrides: []string{"script"}},
			{Name: "build", File: ".gitlab-ci.yml", Line: 12, Origin: "hardcoded"},
		},
	}
	tests := []struct {
		name       string
		components bool
		expr       string
		groups     [][]string
		want       string
	}{
		{
			name:   "the templates and project files, with every name they answer to",
			groups: [][]string{{"templates/go/go"}},
			want: `{
				"file": ".gitlab-ci.yml",
				"includes": [
					{"location": "Jobs/SAST.gitlab-ci.yml", "names": ["Jobs/SAST.gitlab-ci.yml", "Jobs/SAST.gitlab-ci"]},
					{"location": "/go.yml", "names": ["/go.yml", "/go", "templates/go/go"]}
				],
				"jobs": [{"name": "go-build", "file": ".gitlab-ci.yml", "line": 4, "origin": "project", "include": "/go.yml", "overrides": ["script"]}],
				"config": {"required_groups": [["templates/go/go"]]}
			}`,
		},
		{
			name:       "the components, with the groups of an expression",
			components: true,
			expr:       "c/sast/sast AND c/go/go",
			want: `{
				"file": ".gitlab-ci.yml",
				"includes": [{"location": "gitlab.com/c/sast/sast@1", "names": ["c/sast/sast", "gitlab.com/c/sast/sast@1"]}],
				"jobs": [{"name": "go-build", "file": ".gitlab-ci.yml", "line": 4, "origin": "project", "include": "/go.yml", "overrides": ["script"]}],
				"config": {"required_groups": [["c/sast/sast", "c/go/go"]]}
			}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			data, err := json.Marshal(requiredOf(&document.Document{CI: ci}, tt.components, tt.expr, tt.groups))
			require.NoError(t, err)
			assert.JSONEq(t, tt.want, string(data))
		})
	}
}

func TestRequiredGroups(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		expr   string
		groups [][]string
		want   [][]string
	}{
		{name: "the groups as written", groups: [][]string{{"a"}, {"b", "c"}}, want: [][]string{{"a"}, {"b", "c"}}},
		{name: "an expression", expr: "a OR (b AND c)", want: [][]string{{"a"}, {"b", "c"}}},
		{name: "nothing required", want: [][]string{}},
		{name: "an expression that doesn't parse fails closed", expr: "a AND", want: [][]string{{"a AND"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, requiredGroups(tt.expr, tt.groups))
		})
	}
}
