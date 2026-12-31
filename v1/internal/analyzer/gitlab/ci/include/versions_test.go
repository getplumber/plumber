package include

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
			ci: &model.Config{Plumber: model.ConfigFacts{Path: ".gitlab-ci.yml"}, Includes: []model.IncludeEntry{
				{Plumber: model.IncludeEntryFacts{Kind: "component", Latest: "1.2", File: "ci/scan.yml", Line: 3}, Location: "$CI_SERVER_FQDN/C/ci/scan@1.0", Ref: "1.0"},
				{Plumber: model.IncludeEntryFacts{Kind: "project", Latest: "1.1", Line: 5}, Location: "/t.yml", Project: "Acme/ci", Ref: "lib@1.0"},
				{Plumber: model.IncludeEntryFacts{Kind: "project", Line: 7}, Location: "/u.yml", Ref: "main"},
				{Plumber: model.IncludeEntryFacts{Kind: "project", Line: 9}, Location: "/v.yml", Ref: "a@b@1"},
				{Plumber: model.IncludeEntryFacts{Kind: "project", Latest: "1.9.0", Line: 10}, Location: "/w.yml", Ref: "lib@2.0.0"},
				{Plumber: model.IncludeEntryFacts{Kind: "template", Line: 11}, Location: "Jobs/SAST.gitlab-ci.yml"},
			}},
			want: want{includes: []versionedInclude{
				{Source: "$CI_SERVER_FQDN/C/ci/scan", Project: "gitlab.com/c/ci/scan", Version: "1.0", Latest: "1.2", Older: true, File: "ci/scan.yml", Line: 3},
				{Source: "/t.yml", Project: "gitlab.com/acme/ci", Version: "1.0", Latest: "1.1", Older: true, File: ".gitlab-ci.yml", Line: 5},
				{Source: "/u.yml", Version: "main", File: ".gitlab-ci.yml", Line: 7},
				{Source: "/v.yml", Version: "a@b@1", File: ".gitlab-ci.yml", Line: 9},
				{Source: "/w.yml", Version: "2.0.0", Latest: "1.9.0", File: ".gitlab-ci.yml", Line: 10},
			}},
		},
		{name: "no include", ci: &model.Config{}, want: want{includes: []versionedInclude{}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, want{includes: versionedOf(&document.Document{CI: tt.ci, Project: &model.Project{Host: "gitlab.com"}})})
		})
	}
}
