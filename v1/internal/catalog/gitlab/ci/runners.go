package ci

import "github.com/getplumber/plumber/v1/internal/catalog"

func runners() catalog.Control {
	return catalog.Control{
		Name:        "ci.runners",
		Description: "The runners the jobs run on.",
		Issues:      catalog.AuthorizedRunnersIssues("GL-CI-RUNNERS-1", "GL-CI-RUNNERS-2"),
	}
}
