package workflow

import "github.com/getplumber/plumber/v1/internal/config/setting"

type Container struct {
	setting.Toggle

	ForbiddenTags ForbiddenTags `json:"forbidden_tags"`
}

type ForbiddenTags struct {
	setting.Toggle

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
