package include

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configgitlab "github.com/getplumber/plumber/v1/internal/config/gitlab"
	configci "github.com/getplumber/plumber/v1/internal/config/gitlab/ci"
)

func TestOutdated(t *testing.T) {
	t.Parallel()
	type want struct {
		name, policy string
		needs        []check.Need
		input        any
	}
	ci := &model.Config{Plumber: model.ConfigFacts{Path: ".gitlab-ci.yml"}, Includes: []model.IncludeEntry{{Plumber: model.IncludeEntryFacts{Kind: "project", Latest: "1.1", Line: 2}, Location: "/t.yml", Ref: "lib@1.0"}}}
	tests := []struct {
		name      string
		forbidden configci.ForbiddenVersions
		want      want
	}{
		{
			name:      "the includes and the forbidden versions",
			forbidden: configci.ForbiddenVersions{ForbiddenVersions: []string{"main"}},
			want: want{
				name: "outdated", policy: "gitlab.ci.include.outdated", needs: []check.Need{need.Pipeline, need.IncludeVersions},
				input: outdatedInput{
					Includes: []versionedInclude{{Source: "/t.yml", Version: "1.0", Latest: "1.1", Older: true, File: ".gitlab-ci.yml", Line: 2}},
					Config:   outdatedSettings{ForbiddenVersions: []string{"main"}},
				},
			},
		},
		{
			name: "no forbidden version",
			want: want{
				name: "outdated", policy: "gitlab.ci.include.outdated", needs: []check.Need{need.Pipeline, need.IncludeVersions},
				input: outdatedInput{
					Includes: []versionedInclude{{Source: "/t.yml", Version: "1.0", Latest: "1.1", Older: true, File: ".gitlab-ci.yml", Line: 2}},
					Config:   outdatedSettings{ForbiddenVersions: []string{}},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ck := Outdated(configgitlab.Default().CI.Include.Outdated, tt.forbidden)
			input, err := ck.Input(&document.Document{CI: ci})
			require.NoError(t, err)
			assert.Equal(t, tt.want, want{name: ck.Name, policy: ck.Policy, needs: ck.Needs, input: input})
		})
	}
}
