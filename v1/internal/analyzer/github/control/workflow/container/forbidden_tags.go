package container

import (
	shared "github.com/getplumber/plumber/v1/internal/analyzer/control/container"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configworkflow "github.com/getplumber/plumber/v1/pkg/config/github/workflow"
)

func ForbiddenTags(cfg configworkflow.ForbiddenTags) check.Check {
	settings := shared.ForbiddenTagsSettings{
		Tags:                 cfg.Tags,
		MustBePinnedByDigest: cfg.MustBePinnedByDigest,
		ExemptImages:         cfg.ExemptImages,
	}
	return check.New("forbidden_tags", "github.workflow.container.forbidden_tags", cfg, func(doc *document.Document) (any, error) {
		return shared.ForbiddenTagsInput(images(doc), settings), nil
	}).Reads(need.Workflows, need.Imports)
}
