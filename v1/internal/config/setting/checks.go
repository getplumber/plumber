package setting

type DebugTrace struct {
	Toggle

	ForbiddenVariables []string `json:"forbidden_variables,omitzero"`
}

type DockerInDocker struct {
	Toggle

	DetectInsecureDaemon bool `json:"detect_insecure_daemon"`
}

type ForbiddenTags struct {
	Toggle

	Tags []string `json:"tags,omitzero"`

	MustBePinnedByDigest bool `json:"must_be_pinned_by_digest"`

	ExemptImages []string `json:"exempt_images,omitzero"`
}

type ProtectedTags struct {
	Toggle

	NamePatterns []string `json:"name_patterns,omitzero"`

	RequireCreationRestricted bool `json:"require_creation_restricted"`
}

type UnverifiedScripts struct {
	Toggle

	TrustedURLs []string `json:"trusted_urls,omitzero"`
}
