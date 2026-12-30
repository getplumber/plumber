package image

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	sharedimage "github.com/getplumber/plumber/v1/internal/analyzer/shared/image"
	"github.com/getplumber/plumber/v1/internal/check"
	"github.com/getplumber/plumber/v1/internal/config/setting"
)

func ForbiddenTags(cfg setting.ForbiddenTags) check.Check {
	return check.New("forbidden_tags", "gitlab.ci.image.forbidden_tags", cfg, func(doc *document.Document) (any, error) {
		return sharedimage.ForbiddenTagsInput(jobImages(doc.CI), cfg), nil
	}).WithNeeds(need.WithPaths(need.Pipeline, check.Optional(need.VariableValues), check.Optional(need.Project), check.Optional(need.Registry))...)
}
