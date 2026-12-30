package workflow

import "github.com/getplumber/plumber/v1/internal/catalog"

func runners() catalog.Control {
	return catalog.Control{
		Name:        "workflow.runners",
		Description: "The runners the jobs run on.",
		Issues:      catalog.AuthorizedRunnersIssues("GH-WORKFLOW-RUNNERS-1", "GH-WORKFLOW-RUNNERS-2"),
	}
}
