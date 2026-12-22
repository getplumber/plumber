package includes

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
)

func TestVersionedOf(t *testing.T) {
	t.Parallel()
	type want struct {
		includes []versionedInclude
	}
	tests := []struct {
		name string
		ci   *model.Config
		want want
	}{
		{
			name: "the version of each pinned include, at the line that brings it in",
			ci: &model.Config{Path: ".gitlab-ci.yml", Includes: []model.Included{
				{Kind: "component", Location: "gitlab.com/c/ci/scan@1.0", Ref: "1.0", Latest: "1.2", File: "ci/scan.yml", Line: 3},
				{Kind: "project", Location: "/t.yml", Ref: "lib@1.0", Latest: "1.1", Line: 5},
				{Kind: "project", Location: "/u.yml", Ref: "main", Line: 7},
				{Kind: "project", Location: "/v.yml", Ref: "a@b@1", Line: 9},
				{Kind: "template", Location: "Jobs/SAST.gitlab-ci.yml", Line: 11},
			}},
			want: want{includes: []versionedInclude{
				{Source: "gitlab.com/c/ci/scan", Version: "1.0", Latest: "1.2", File: "ci/scan.yml", Line: 3},
				{Source: "/t.yml", Version: "1.0", Latest: "1.1", File: ".gitlab-ci.yml", Line: 5},
				{Source: "/u.yml", Version: "main", File: ".gitlab-ci.yml", Line: 7},
				{Source: "/v.yml", Version: "a@b@1", File: ".gitlab-ci.yml", Line: 9},
			}},
		},
		{name: "no include", ci: &model.Config{}, want: want{includes: []versionedInclude{}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, want{includes: versionedOf(&document.Document{CI: tt.ci})})
		})
	}
}
