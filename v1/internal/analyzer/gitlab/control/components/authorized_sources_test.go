package components

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configgitlab "github.com/getplumber/plumber/v1/pkg/config/gitlab"
)

func TestAuthorizedSources(t *testing.T) {
	t.Parallel()
	type want struct {
		name, policy string
		needs        []check.Need
		notices      []check.OfflineNotice
	}
	needs := []check.Need{need.Pipeline, check.Optional(need.Project)}
	notice := "the GitLab host and project aren't known without CI_SERVER_FQDN and CI_PROJECT_PATH, " +
		"so trust_same_group_components and trust_same_instance_components trust no component"
	tests := []struct {
		name string
		cfg  configgitlab.ComponentAuthorizedSources
		want want
	}{
		{
			name: "a trust that needs the host warns offline unless CI_SERVER_FQDN is set",
			cfg:  configgitlab.ComponentAuthorizedSources{TrustSameInstanceComponents: true},
			want: want{name: "authorized_sources", policy: "gitlab.components.authorized_sources", needs: needs, notices: []check.OfflineNotice{{Text: notice, Unless: []string{"CI_SERVER_FQDN", "CI_PROJECT_PATH"}}}},
		},
		{
			name: "no trust that needs the host never warns",
			cfg:  configgitlab.ComponentAuthorizedSources{TrustGitLabOfficialComponents: true},
			want: want{name: "authorized_sources", policy: "gitlab.components.authorized_sources", needs: needs},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ck := AuthorizedSources(tt.cfg)
			_, err := ck.Input(&document.Document{CI: &model.Config{}})
			require.NoError(t, err)
			assert.Equal(t, tt.want, want{name: ck.Name, policy: ck.Policy, needs: ck.Needs, notices: ck.OfflineNotices})
		})
	}
}

func TestComponentSourcesOf(t *testing.T) {
	t.Parallel()
	type want struct {
		input componentSourcesInput
	}
	cfg := configgitlab.ComponentAuthorizedSources{
		TrustedComponents:        []string{"${CI_SERVER_FQDN}/Shared/*", "$OTHER/x/*"},
		TrustSameGroupComponents: true,
	}
	ci := &model.Config{Plumber: model.ConfigFacts{Path: ".gitlab-ci.yml"}, Includes: []model.Included{
		{Plumber: model.IncludedFacts{Kind: "component", Line: 2}, Location: "${CI_SERVER_FQDN}/Acme/scan@1.0"},
		{Plumber: model.IncludedFacts{Kind: "component", Line: 3}, Location: "$CI_SERVER_HOST/$CI_PROJECT_NAMESPACE/lint@1"},
		{Plumber: model.IncludedFacts{Kind: "component", File: "ci/a.yml", Line: 4}, Location: "gitlab.com/c/../x/build@2"},
		{Plumber: model.IncludedFacts{Kind: "project", Line: 6}, Location: "/t.yml", Ref: "main"},
	}}
	tests := []struct {
		name string
		doc  *document.Document
		want want
	}{
		{
			name: "the project's variables expanded in sources and patterns",
			doc:  &document.Document{CI: ci, Project: &model.Project{Path: "Acme/app", Host: "Git.Acme.io"}},
			want: want{input: componentSourcesInput{
				Components: []sourcedComponent{
					{Source: "git.acme.io/Acme/scan", Canonical: "git.acme.io/acme/scan", File: ".gitlab-ci.yml", Line: 2},
					{Source: "git.acme.io/acme/lint", Canonical: "git.acme.io/acme/lint", File: ".gitlab-ci.yml", Line: 3},
					{Source: "gitlab.com/c/../x/build", Canonical: "gitlab.com/c/../x/build", DotSegment: true, File: "ci/a.yml", Line: 4},
				},
				Host: "git.acme.io", Group: "acme",
				Config: componentSourcesSettings{TrustedComponents: []string{"git.acme.io/shared/*", "$other/x/*"}, TrustSameGroupComponents: true},
			}},
		},
		{
			name: "no project: the variables stay",
			doc:  &document.Document{CI: ci},
			want: want{input: componentSourcesInput{
				Components: []sourcedComponent{
					{Source: "$CI_SERVER_FQDN/Acme/scan", Canonical: "$ci_server_fqdn/acme/scan", Variable: true, File: ".gitlab-ci.yml", Line: 2},
					{Source: "$CI_SERVER_HOST/$CI_PROJECT_NAMESPACE/lint", Canonical: "$ci_server_host/$ci_project_namespace/lint", Variable: true, File: ".gitlab-ci.yml", Line: 3},
					{Source: "gitlab.com/c/../x/build", Canonical: "gitlab.com/c/../x/build", DotSegment: true, File: "ci/a.yml", Line: 4},
				},
				Config: componentSourcesSettings{TrustedComponents: []string{"$ci_server_fqdn/shared/*", "$other/x/*"}, TrustSameGroupComponents: true},
			}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, want{input: componentSourcesOf(tt.doc, cfg)})
		})
	}
}

func TestPredefined(t *testing.T) {
	t.Parallel()
	type want struct {
		known map[string]string
	}
	tests := []struct {
		name    string
		project *model.Project
		want    want
	}{
		{
			name:    "the host and the project",
			project: &model.Project{Host: "Git.Acme.io", Path: "Acme/Team/app"},
			want: want{known: map[string]string{
				"CI_SERVER_FQDN": "git.acme.io", "CI_SERVER_HOST": "git.acme.io", "CI_SERVER_URL": "git.acme.io",
				"CI_PROJECT_PATH": "acme/team/app", "CI_PROJECT_NAMESPACE": "acme/team", "CI_PROJECT_ROOT_NAMESPACE": "acme",
			}},
		},
		{name: "a project with no host and no path", project: &model.Project{DefaultBranch: "main"}, want: want{known: map[string]string{}}},
		{name: "no project", want: want{known: map[string]string{}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, want{known: predefined(tt.project)})
		})
	}
}

func TestDotSegment(t *testing.T) {
	t.Parallel()
	type want struct {
		dot bool
	}
	tests := []struct {
		name   string
		source string
		want   want
	}{
		{name: "a plain path", source: "gitlab.com/g/scan"},
		{name: "a .. segment", source: "gitlab.com/g/../scan", want: want{dot: true}},
		{name: "a . segment", source: "gitlab.com/./scan", want: want{dot: true}},
		{name: "an encoded dot", source: "gitlab.com/g/%2e%2e/scan", want: want{dot: true}},
		{name: "an encoded slash", source: "gitlab.com/g/x%2f..%2fevil/scan", want: want{dot: true}},
		{name: "a backslash", source: `gitlab.com/g/x\..\evil/scan`, want: want{dot: true}},
		{name: "dots inside a name", source: "gitlab.com/g/a..b", want: want{dot: false}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, want{dot: dotSegment(tt.source)})
		})
	}
}
