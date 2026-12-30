package image

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	sharedimage "github.com/getplumber/plumber/v1/internal/analyzer/shared/image"
	"github.com/getplumber/plumber/v1/internal/check"
	configci "github.com/getplumber/plumber/v1/internal/config/gitlab/ci"
)

func ForbiddenTags(cfg configci.ForbiddenTags) check.Check {
	settings := sharedimage.ForbiddenTagsSettings{
		Tags:                 cfg.Tags,
		MustBePinnedByDigest: cfg.MustBePinnedByDigest,
		ExemptImages:         cfg.ExemptImages,
	}
	return check.New("forbidden_tags", "gitlab.ci.image.forbidden_tags", cfg, func(doc *document.Document) (any, error) {
		return sharedimage.ForbiddenTagsInput(jobImages(doc.CI), settings), nil
	}).WithNeeds(need.Pipeline, check.Optional(need.Variables), check.Optional(need.SettingsVariables), check.Optional(need.Project))
}
