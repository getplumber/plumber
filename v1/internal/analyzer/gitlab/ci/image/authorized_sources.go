// Package image prepares what the checks of gitlab.ci.image decide on.
package image

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	sharedimage "github.com/getplumber/plumber/v1/internal/analyzer/shared/image"
	"github.com/getplumber/plumber/v1/internal/check"
	configci "github.com/getplumber/plumber/v1/internal/config/gitlab/ci"
)

func AuthorizedSources(cfg configci.AuthorizedSources) check.Check {
	settings := sharedimage.AuthorizedSourcesSettings{
		TrustedURLs:                  cfg.TrustedURLs,
		TrustDockerHubOfficialImages: cfg.TrustDockerHubOfficialImages,
	}
	return check.New("authorized_sources", "gitlab.ci.image.authorized_sources", cfg, func(doc *document.Document) (any, error) {
		return sharedimage.AuthorizedSourcesInput(jobImages(doc.CI), settings), nil
	}).Reads(need.Pipeline, check.Optional(need.Variables))
}
