package workflow

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configgithub "github.com/getplumber/plumber/v1/pkg/config/github"
)

func MissingPermissions(cfg configgithub.MissingPermissions) check.Check {
	return check.New("missing_permissions", "github.workflow.missing_permissions", cfg, func(doc *document.Document) (any, error) {
		return permissionsOf(doc), nil
	}).Reads(need.Workflows)
}
