package workflow

import "github.com/getplumber/plumber/v1/internal/catalog"

func services() catalog.Control {
	return catalog.Control{
		Name:        "workflow.services",
		Description: "The services the jobs start.",
		Issues:      catalog.DockerInDockerIssues("GH-WORKFLOW-SERVICES-1", "GH-WORKFLOW-SERVICES-2"),
	}
}
