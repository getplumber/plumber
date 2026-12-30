package workflow

import "github.com/getplumber/plumber/v1/internal/config/control"

type Container struct {
	control.Toggle

	ForbiddenTags ForbiddenTags `json:"forbidden_tags"`
}

type ForbiddenTags struct {
	control.Toggle

	Tags []string `json:"tags,omitzero"`

	MustBePinnedByDigest bool `json:"must_be_pinned_by_digest"`

	ExemptImages []string `json:"exempt_images,omitzero"`
}

func defaultContainer() Container {
	return Container{
		Enabled: true,
		ForbiddenTags: ForbiddenTags{
			Enabled: true,
			Tags: []string{
				"latest",
				"dev",
				"development",
				"staging",
				"main",
				"master",
			},
			MustBePinnedByDigest: true,
		},
	}
}

func container() control.Control {
	return control.Control{
		Name:        "workflow.container",
		Description: "Where the jobs' container images come from and how they are referenced.",
		Issues:      control.ForbiddenTagsIssues("GH-WORKFLOW-CONTAINER-1", "GH-WORKFLOW-CONTAINER-2"),
	}
}
