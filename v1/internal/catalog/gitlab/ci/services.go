package ci

import "github.com/getplumber/plumber/v1/internal/catalog"

func services() catalog.Control {
	return catalog.Control{
		Name:        "ci.services",
		Description: "The services the jobs start.",
		Issues:      catalog.DockerInDockerIssues("GL-CI-SERVICES-1", "GL-CI-SERVICES-2"),
	}
}
