package github

import "github.com/getplumber/plumber/v1/pkg/config/control"

// Container holds the container controls.
type Container struct {
	ImageMustNotUseForbiddenTags *ImageMustNotUseForbiddenTags `json:"image_must_not_use_forbidden_tags,omitzero"`
}

// ImageMustNotUseForbiddenTags is the configuration of the control
// container.image_must_not_use_forbidden_tags. Flags container images
// referenced by mutable or forbidden tags (such as latest) and, when
// configured, requires images to be pinned by digest.
type ImageMustNotUseForbiddenTags struct {
	control.Toggle

	// List of forbidden tags, such as latest or dev.
	Tags []string `json:"tags,omitzero"`

	// When true, all images must use immutable digest references, taking
	// precedence over the forbidden tags list.
	MustBePinnedByDigest bool `json:"must_be_pinned_by_digest"`

	// Images exempt from both the forbidden-tag and the digest checks while
	// they use one of the forbidden tags, matched on registry/name without tag
	// or digest (glob patterns as in trusted_urls).
	ExemptImages []string `json:"exempt_images,omitzero"`
}

// defaultContainer returns the container controls of the built-in default.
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
