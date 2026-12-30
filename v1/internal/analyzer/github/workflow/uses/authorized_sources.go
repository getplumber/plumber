package uses

import (
	"strings"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configworkflow "github.com/getplumber/plumber/v1/internal/config/github/workflow"
)

type sourcesInput struct {
	References   []document.Reference        `json:"references"`
	Repositories map[string]model.Repository `json:"repositories"`
	Repository   string                      `json:"repository"`
	Config       sourcesSettings             `json:"config"`
}

type sourcesSettings struct {
	TrustGitHubOfficialActions bool     `json:"trust_github_official_actions"`
	TrustSameOrgActions        bool     `json:"trust_same_org_actions"`
	MinimumStars               int      `json:"minimum_stars"`
	TrustedGitHubActions       []string `json:"trusted_github_actions"`
}

func AuthorizedSources(cfg configworkflow.AuthorizedSources) check.Check {
	settings := sourcesSettings{
		TrustGitHubOfficialActions: cfg.TrustGitHubOfficialActions, TrustSameOrgActions: cfg.TrustSameOrgActions,
		MinimumStars: cfg.MinimumStars, TrustedGitHubActions: []string{},
	}
	for _, pattern := range cfg.TrustedGitHubActions {
		settings.TrustedGitHubActions = append(settings.TrustedGitHubActions, strings.ToLower(pattern))
	}
	ck := check.New("authorized_sources", "github.workflow.uses.authorized_sources", cfg, func(doc *document.Document) (any, error) {
		return sourcesInput{
			References: doc.References(), Repositories: doc.ImportData.Repositories, Repository: doc.RepositoryPath(), Config: settings,
		}, nil
	}).WithNeeds(need.Workflows, need.Imports, check.Optional(need.Repositories)).WarnsOffline(unknownRepository, document.RepositoryVariable)
	if cfg.MinimumStars > 0 {
		ck = ck.WarnsOffline("the stars of the actions aren't read, so minimum_stars authorizes none")
	}
	return ck
}
