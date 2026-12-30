package permissions

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configworkflow "github.com/getplumber/plumber/v1/internal/config/github/workflow"
)

func MissingPermissions(cfg configworkflow.MissingPermissions) check.Check {
	return check.New("missing_permissions", "github.workflow.permissions.missing_permissions", cfg, func(doc *document.Document) (any, error) {
		return permissionsOf(doc), nil
	}).WithNeeds(need.Workflows)
}
