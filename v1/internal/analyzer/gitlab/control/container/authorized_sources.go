package container

import (
	shared "github.com/getplumber/plumber/v1/internal/analyzer/control/container"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configgitlab "github.com/getplumber/plumber/v1/pkg/config/gitlab"
)

func AuthorizedSources(cfg configgitlab.ContainerAuthorizedSources) check.Check {
	settings := shared.AuthorizedSourcesSettings{
		TrustedURLs:                  cfg.TrustedURLs,
		TrustDockerHubOfficialImages: cfg.TrustDockerHubOfficialImages,
	}
	return check.New("authorized_sources", "gitlab.container.authorized_sources", cfg, func(doc *document.Document) (any, error) {
		return shared.AuthorizedSourcesInput(jobImages(doc.CI), settings), nil
	}).Reads(need.Pipeline, check.Optional(need.Variables))
}
