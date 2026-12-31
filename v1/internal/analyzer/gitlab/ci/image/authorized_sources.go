// Package image prepares what the checks of gitlab.ci.image decide on.
package image

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	sharedimage "github.com/getplumber/plumber/v1/internal/analyzer/shared/image"
	"github.com/getplumber/plumber/v1/internal/check"
	configci "github.com/getplumber/plumber/v1/internal/config/gitlab/ci"
)

type authorizedSourcesSettings struct {
	TrustedURLs                  []string `json:"trusted_urls"`
	TrustDockerHubOfficialImages bool     `json:"trust_docker_hub_official_images"`
}

type authorizedSourcesInput struct {
	Images []sourcedImage            `json:"images"`
	Config authorizedSourcesSettings `json:"config"`
}

type sourcedImage struct {
	sharedimage.Image

	Source   string `json:"source"`
	Tag      string `json:"tag"`
	Digest   string `json:"digest"`
	Official bool   `json:"official"`
}

func AuthorizedSources(cfg configci.AuthorizedSources) check.Check {
	return check.New("authorized_sources", "gitlab.ci.image.authorized_sources", cfg, func(doc *document.Document) (any, error) {
		return authorizedSourcesInputOf(jobImages(doc.CI), cfg), nil
	}).WithNeeds(need.Pipeline, check.Optional(need.VariableValues))
}

func authorizedSourcesInputOf(images []sharedimage.Image, cfg configci.AuthorizedSources) authorizedSourcesInput {
	in := authorizedSourcesInput{
		Images: []sourcedImage{},
		Config: authorizedSourcesSettings{
			TrustedURLs:                  sharedimage.SourcePatterns(cfg.TrustedURLs),
			TrustDockerHubOfficialImages: cfg.TrustDockerHubOfficialImages,
		},
	}
	for _, img := range images {
		sourced := sourcedImage{Image: img}
		if img.Resolved {
			ref := sharedimage.ParseReference(img.Ref)
			sourced.Source, sourced.Official = sharedimage.SourceOf(img.Ref)
			sourced.Tag, sourced.Digest = ref.Tag, ref.Digest
		}
		in.Images = append(in.Images, sourced)
	}
	return in
}
