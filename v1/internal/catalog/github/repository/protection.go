package repository

import (
	"slices"

	"github.com/getplumber/plumber/v1/internal/catalog"
)

func protection() catalog.Control {
	return catalog.Control{
		Name:        "repository.protection",
		Description: "The protection of branches and tags in the repository settings.",
		Issues: slices.Concat(
			catalog.BranchesIssues("GH-REPOSITORY-PROTECTION-1", "GH-REPOSITORY-PROTECTION-2"),
			catalog.TagsIssues("GH-REPOSITORY-PROTECTION-3"),
		),
	}
}
