package control

import "slices"

func Container(extra ...Issue) Control {
	return Control{
		Name:        "container",
		Description: "Where the jobs' container images come from and how they are referenced.",
		Issues: slices.Concat(
			forbiddenTags(),
			extra,
		),
	}
}

func forbiddenTags() []Issue {
	return []Issue{
		{
			Code:        "ISSUE-102",
			Setting:     "forbidden_tags",
			Severity:    SeverityMedium,
			Title:       "Forbidden container image tag",
			Description: "A container image in the pipeline uses a tag that is forbidden by the configuration (e.g., 'latest', 'dev'). Mutable tags make builds non-reproducible because the underlying image can change without notice.",
			Remediation: "Pin the image to a specific immutable version tag (e.g., 'python:3.12.1' instead of 'python:latest'). Configure forbidden tags in .plumber.yaml under container.forbidden_tags.tags, in the github or gitlab section.",
			Role:        RoleEntry,
			EntryKind:   EntryMutableDependency,
		},
		{
			Code:        "ISSUE-103",
			Setting:     "forbidden_tags",
			Severity:    SeverityHigh,
			Title:       "Container image is not pinned by digest",
			Description: "A container image in the pipeline is not pinned by its SHA256 digest. Without digest pinning, a tag can be reassigned to a different image, introducing supply chain risks.",
			Remediation: "Pin the image using its digest: 'image: registry.example.com/myimage@sha256:abc123...'. You can find the digest with 'docker inspect --format={{.RepoDigests}} <image>'.",
			Role:        RoleEntry,
			EntryKind:   EntryMutableDependency,
		},
	}
}
