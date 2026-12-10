package github

import "github.com/getplumber/plumber/v1/pkg/config/control"

type Container struct {
	ImageMustNotUseForbiddenTags *ImageMustNotUseForbiddenTags `json:"image_must_not_use_forbidden_tags,omitzero"`
}

type ImageMustNotUseForbiddenTags struct {
	control.Toggle

	Tags []string `json:"tags,omitzero"`

	MustBePinnedByDigest bool `json:"must_be_pinned_by_digest"`

	ExemptImages []string `json:"exempt_images,omitzero"`
}

func defaultContainer() Container {
	return Container{
		ImageMustNotUseForbiddenTags: &ImageMustNotUseForbiddenTags{
			Toggle: control.Toggle{Enabled: true},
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
