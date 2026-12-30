package workflow

import "github.com/getplumber/plumber/v1/internal/catalog"

func container() catalog.Control {
	return catalog.Control{
		Name:        "workflow.container",
		Description: "Where the jobs' container images come from and how they are referenced.",
		Issues:      catalog.ForbiddenTagsIssues("GH-WORKFLOW-CONTAINER-1", "GH-WORKFLOW-CONTAINER-2"),
	}
}
