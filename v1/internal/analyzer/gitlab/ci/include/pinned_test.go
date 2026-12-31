package include

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configci "github.com/getplumber/plumber/v1/internal/config/gitlab/ci"
)

func TestPinned(t *testing.T) {
	t.Parallel()
	type want struct {
		notices []check.OfflineNotice
	}
	tests := []struct {
		name string
		cfg  configci.PinnedIncludes
		want want
	}{
		{name: "no group to know"},
		{name: "the group warns offline", cfg: configci.PinnedIncludes{TrustSameGroup: true}, want: want{[]check.OfflineNotice{{
			Text:   "the GitLab host and project aren't known without CI_SERVER_FQDN and CI_PROJECT_PATH, so the trust_same_group of pinned trusts no include",
			Unless: []string{"CI_SERVER_FQDN", "CI_PROJECT_PATH"},
		}}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ck := Pinned(tt.cfg, configci.ForbiddenVersions{})
			assert.Equal(t, []string{"pinned", "gitlab.ci.include.pinned"}, []string{ck.Name, ck.Policy})
			assert.Equal(t, []check.Need{need.Pipeline, check.Optional(need.Project), check.Optional(need.Registry), check.Optional(need.VariableSettings)}, ck.Needs)
			assert.Equal(t, tt.want, want{ck.OfflineNotices})
			_, err := ck.Input(&document.Document{CI: &model.Config{}})
			require.NoError(t, err)
		})
	}
}

func TestPinnedOf(t *testing.T) {
	t.Parallel()
	const file = ".gitlab-ci.yml"
	included := model.Decode(file, []byte(`include:
  - local: a.yml
  - template: T.yml
  - remote: https://me:pw@CI.example.com/A.yml?private_token=x
    integrity: sha256-x
  - remote: $CI_SERVER_URL/Me/ci/-/raw/main/c.yml
  - component: $CI_SERVER_FQDN/Acme/scan/job@1.0
  - project: Acme/ci
    ref: scan@1.2
    file: /b.yml
`)).IncludeEntries()
	project := &model.Project{Host: "gitlab.com", Path: "Me/App", DefaultBranch: "dev"}
	type want struct {
		input pinnedInput
	}
	tests := []struct {
		name      string
		project   *model.Project
		forbidden configci.ForbiddenVersions
		want      want
	}{
		{
			name: "every external include, without the secrets of its URL", project: project,
			forbidden: configci.ForbiddenVersions{Enabled: true, ForbiddenVersions: []string{"main"}, DefaultBranchIsForbiddenVersion: true},
			want: want{pinnedInput{
				Includes: []externalInclude{
					{Kind: "remote", Source: "https://CI.example.com/A.yml", Address: "ci.example.com/a.yml", Integrity: "sha256-x", File: file, Line: 4},
					{Kind: "remote", Source: "gitlab.com/Me/ci/-/raw/main/c.yml", Address: "gitlab.com/me/ci/-/raw/main/c.yml", File: file, Line: 6},
					{Kind: "component", Source: "$CI_SERVER_FQDN/Acme/scan/job", Address: "gitlab.com/acme/scan/job", Ref: "1.0", Version: "1.0", File: file, Line: 7},
					{Kind: "project", Source: "/b.yml", Address: "gitlab.com/acme/ci", Ref: "scan@1.2", Version: "1.2", File: file, Line: 9},
				},
				Host: "gitlab.com", Project: "me/app", Group: "me",
				Config: pinnedSettings{TrustedSources: []string{"gitlab.com/acme/*"}, ForbiddenVersions: []string{"main", "dev"}},
			}},
		},
		{
			name: "forbidden_versions turned off, and no project", forbidden: configci.ForbiddenVersions{ForbiddenVersions: []string{"main"}},
			want: want{pinnedInput{
				Includes: []externalInclude{
					{Kind: "remote", Source: "https://CI.example.com/A.yml", Address: "ci.example.com/a.yml", Integrity: "sha256-x", File: file, Line: 4},
					{Kind: "remote", Source: "$CI_SERVER_URL/Me/ci/-/raw/main/c.yml", Address: "$ci_server_url/me/ci/-/raw/main/c.yml", File: file, Line: 6},
					{Kind: "component", Source: "$CI_SERVER_FQDN/Acme/scan/job", Address: "$ci_server_fqdn/acme/scan/job", Ref: "1.0", Version: "1.0", File: file, Line: 7},
					{Kind: "project", Source: "/b.yml", Address: "acme/ci", Ref: "scan@1.2", Version: "1.2", File: file, Line: 9},
				},
				Config: pinnedSettings{TrustedSources: []string{"$ci_server_fqdn/acme/*"}, ForbiddenVersions: []string{}},
			}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			doc := &document.Document{Project: tt.project, CI: &model.Config{Includes: included}}
			cfg := configci.PinnedIncludes{TrustedSources: []string{"$CI_SERVER_FQDN/Acme/*"}}
			assert.Equal(t, tt.want, want{pinnedOf(doc, cfg, tt.forbidden)})
		})
	}
}

func TestWithoutSecrets(t *testing.T) {
	t.Parallel()
	type want struct {
		address string
	}
	tests := []struct {
		name    string
		address string
		want    want
	}{
		{name: "nothing to hide", address: "https://a.example/b.yml", want: want{"https://a.example/b.yml"}},
		{name: "a user and a query", address: "https://me@a.example/b.yml?token=x#y", want: want{"https://a.example/b.yml"}},
		{name: "a fragment, in a URL that doesn't parse", address: "https://me@$HOST:$PORT/%zz.yml#x", want: want{"https://$HOST:$PORT/%zz.yml"}},
		{name: "an input", address: "https://a.example/$[[ inputs.v ]]/b.yml", want: want{"https://a.example/$[[ inputs.v ]]/b.yml"}},
		{name: "no scheme and no path", address: "gitlab.com", want: want{"gitlab.com"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, want{withoutSecrets(tt.address)})
		})
	}
}
