package uses

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configworkflow "github.com/getplumber/plumber/v1/internal/config/github/workflow"
)

func TestAuthorizedSources(t *testing.T) {
	t.Parallel()
	repositories := map[string]model.Repository{"acme/a": {StargazerCount: 3}}
	unknown := check.OfflineNotice{Text: unknownRepository, Unless: []string{"GITHUB_REPOSITORY"}}
	type want struct {
		notices  []check.OfflineNotice
		settings sourcesSettings
	}
	tests := []struct {
		name string
		cfg  configworkflow.AuthorizedSources
		want want
	}{
		{
			name: "patterns in lower case",
			cfg:  configworkflow.AuthorizedSources{TrustSameOrgActions: true, TrustedGitHubActions: []string{"Acme/*"}},
			want: want{
				notices:  []check.OfflineNotice{unknown},
				settings: sourcesSettings{TrustSameOrgActions: true, TrustedGitHubActions: []string{"acme/*"}},
			},
		},
		{
			name: "stars can't be read offline",
			cfg:  configworkflow.AuthorizedSources{TrustGitHubOfficialActions: true, MinimumStars: 100},
			want: want{
				notices:  []check.OfflineNotice{unknown, {Text: "the stars of the actions aren't read, so minimum_stars authorizes none"}},
				settings: sourcesSettings{TrustGitHubOfficialActions: true, MinimumStars: 100, TrustedGitHubActions: []string{}},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ck := AuthorizedSources(tt.cfg)
			assert.Equal(t, "authorized_sources", ck.Name)
			assert.Equal(t, "github.workflow.uses.authorized_sources", ck.Policy)
			assert.Equal(t, []check.Need{need.Workflows, need.Imports, check.Optional(need.Repositories)}, ck.Needs)
			assert.Equal(t, tt.want.notices, ck.OfflineNotices)
			got, err := ck.Input(&document.Document{Repository: "github.com/o/r", ImportData: document.ImportData{Repositories: repositories}})
			require.NoError(t, err)
			assert.Equal(t, sourcesInput{
				References: []document.Reference{}, Repositories: repositories, Repository: "o/r", Config: tt.want.settings,
			}, got)
		})
	}
}
