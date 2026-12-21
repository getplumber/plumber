package container

import (
	shared "github.com/getplumber/plumber/v1/internal/analyzer/control/container"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configgitlab "github.com/getplumber/plumber/v1/pkg/config/gitlab"
)

func ForbiddenTags(cfg configgitlab.ForbiddenTags) check.Check {
	settings := shared.ForbiddenTagsSettings{
		Tags:                 cfg.Tags,
		MustBePinnedByDigest: cfg.MustBePinnedByDigest,
		ExemptImages:         cfg.ExemptImages,
	}
	return check.New("forbidden_tags", "gitlab.container.forbidden_tags", cfg, func(doc *document.Document) (any, error) {
		return shared.ForbiddenTagsInput(jobImages(doc.CI), settings), nil
	}).Reads(need.Pipeline, check.Optional(need.Variables))
}
