package workflow

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configgithub "github.com/getplumber/plumber/v1/pkg/config/github"
)

func WriteAllPermissions(cfg configgithub.WriteAllPermissions) check.Check {
	return check.New("write_all_permissions", "github.workflow.write_all_permissions", cfg, func(doc *document.Document) (any, error) {
		return permissionsOf(doc), nil
	}).Reads(need.Workflows)
}
