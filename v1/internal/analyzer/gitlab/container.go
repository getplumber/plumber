package gitlab

import (
	"cmp"
	"strings"

	"github.com/getplumber/plumber/v1/internal/analyzer/control/container"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/check"
	configgitlab "github.com/getplumber/plumber/v1/pkg/config/gitlab"
)

func forbiddenTags(cfg configgitlab.ForbiddenTags) check.Check {
	settings := container.ForbiddenTagsSettings{
		Tags:                 cfg.Tags,
		MustBePinnedByDigest: cfg.MustBePinnedByDigest,
		ExemptImages:         cfg.ExemptImages,
	}
	return check.New("forbidden_tags", "gitlab.container.forbidden_tags", cfg, func(doc *Document) (any, error) {
		return container.ForbiddenTagsInput(jobImages(doc.CI), settings), nil
	}).Reads(pipeline, check.Optional(variables))
}

func authorizedSources(cfg configgitlab.ContainerAuthorizedSources) check.Check {
	settings := container.AuthorizedSourcesSettings{
		TrustedURLs:                  cfg.TrustedURLs,
		TrustDockerHubOfficialImages: cfg.TrustDockerHubOfficialImages,
	}
	return check.New("authorized_sources", "gitlab.container.authorized_sources", cfg, func(doc *Document) (any, error) {
		return container.AuthorizedSourcesInput(jobImages(doc.CI), settings), nil
	}).Reads(pipeline, check.Optional(variables))
}

func jobImages(ci *model.Config) []container.Image {
	var images []container.Image
	for _, job := range ci.Jobs {
		img := jobImage(ci, job)
		if job.Trigger || img == nil {
			continue
		}
		images = append(images, container.Image{
			Ref:      img.Ref,
			Job:      job.Name,
			File:     cmp.Or(img.File, job.File, ci.Path),
			Line:     img.Line,
			Resolved: !strings.Contains(img.Ref, "$"),
		})
	}
	return images
}

func jobImage(ci *model.Config, job model.Job) *model.Image {
	if job.Image != nil && job.Image.Ref != "" {
		return job.Image
	}
	if job.InheritDefaultImage && !job.Unresolved && ci.Default != nil && ci.Default.Ref != "" {
		return ci.Default
	}
	return nil
}
