package workflow

import "github.com/getplumber/plumber/v1/internal/catalog"

func jobs() catalog.Control {
	return catalog.Control{
		Name:        "workflow.jobs",
		Description: "Whether the security jobs can still fail the workflow.",
		Issues:      catalog.WeakenedSecurityJobsIssues("GH-WORKFLOW-JOBS-1"),
	}
}
