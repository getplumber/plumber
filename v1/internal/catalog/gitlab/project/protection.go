package project

import (
	"slices"

	"github.com/getplumber/plumber/v1/internal/catalog"
)

func protection() catalog.Control {
	return catalog.Control{
		Name:        "project.protection",
		Description: "The protection of branches and tags in the project settings.",
		Issues:      slices.Concat(catalog.BranchesIssues("GL-PROJECT-PROTECTION-1", "GL-PROJECT-PROTECTION-2"), catalog.TagsIssues("GL-PROJECT-PROTECTION-3")),
	}
}
