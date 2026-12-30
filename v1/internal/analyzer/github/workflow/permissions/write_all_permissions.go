package permissions

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configworkflow "github.com/getplumber/plumber/v1/internal/config/github/workflow"
)

func WriteAllPermissions(cfg configworkflow.WriteAllPermissions) check.Check {
	return check.New("write_all_permissions", "github.workflow.permissions.write_all_permissions", cfg, func(doc *document.Document) (any, error) {
		return permissionsOf(doc), nil
	}).WithNeeds(need.Workflows)
}
