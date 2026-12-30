// Package container prepares what the checks of github.workflow.container decide on.
package container

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	sharedimage "github.com/getplumber/plumber/v1/internal/analyzer/shared/image"
	"github.com/getplumber/plumber/v1/internal/check"
	"github.com/getplumber/plumber/v1/internal/config/setting"
)

func ForbiddenTags(cfg setting.ForbiddenTags) check.Check {
	return check.New("forbidden_tags", "github.workflow.container.forbidden_tags", cfg, func(doc *document.Document) (any, error) {
		return sharedimage.ForbiddenTagsInput(images(doc), cfg), nil
	}).WithNeeds(need.Workflows, need.Imports)
}
