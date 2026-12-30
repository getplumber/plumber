package catalog

func ForbiddenTagsIssues(forbiddenTag, noDigest string) []Issue {
	return []Issue{
		{
			Code:        forbiddenTag,
			OldCode:     "ISSUE-102",
			Setting:     "forbidden_tags",
			Severity:    SeverityMedium,
			Title:       "Forbidden container image tag",
			Fix:         "use a tag for one exact version, or a digest",
			OWASP:       OWASPDependencyChain,
			CWE:         CWE494,
			Description: "A container image in the pipeline uses a tag that is forbidden by the configuration (e.g., 'latest', 'dev'). Mutable tags make builds non-reproducible because the underlying image can change without notice.",
			Remediation: "Pin the image to a specific immutable version tag (e.g., 'python:3.12.1' instead of 'python:latest'). Configure forbidden tags in .plumber.yaml under github.workflow.container.forbidden_tags.tags or gitlab.ci.image.forbidden_tags.tags.",
			Role:        RoleEntry,
			EntryKind:   EntryMutableDependency,
		},
		{
			Code:        noDigest,
			OldCode:     "ISSUE-103",
			Setting:     "forbidden_tags",
			Severity:    SeverityHigh,
			Title:       "Container image is not pinned by digest",
			Fix:         "add the digest of the image: image@sha256:<digest>",
			OWASP:       OWASPDependencyChain,
			CWE:         CWE494,
			Description: "A container image in the pipeline is not pinned by its SHA256 digest. Without digest pinning, a tag can be reassigned to a different image, introducing supply chain risks.",
			Remediation: "Pin the image using its digest: 'image: registry.example.com/myimage@sha256:abc123...'. You can find the digest with 'docker inspect --format={{.RepoDigests}} <image>'.",
			Role:        RoleEntry,
			EntryKind:   EntryMutableDependency,
		},
	}
}
