package github

// Container holds the controls of the container images.
type Container struct {
	ImageMustNotUseForbiddenTags *ImageMustNotUseForbiddenTags `json:"image_must_not_use_forbidden_tags,omitempty"`
}

// ImageMustNotUseForbiddenTags is the configuration of the control
// container.image_must_not_use_forbidden_tags.
type ImageMustNotUseForbiddenTags struct {
	// Tags are the forbidden tags.
	Tags []string `json:"tags"`
	// MustBePinnedByDigest asks for every image to be pinned by digest.
	MustBePinnedByDigest bool `json:"must_be_pinned_by_digest"`
}
