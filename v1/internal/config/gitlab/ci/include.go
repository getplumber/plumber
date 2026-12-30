package ci

import "github.com/getplumber/plumber/v1/internal/config/control"

type Include struct {
	control.Toggle

	CollidingRefs        CollidingRefs        `json:"colliding_refs"`
	Outdated             OutdatedIncludes     `json:"outdated"`
	ForbiddenVersions    ForbiddenVersions    `json:"forbidden_versions"`
	Pinned               PinnedIncludes       `json:"pinned"`
	RequiredTemplates    RequiredTemplates    `json:"required_templates"`
	RequiredComponents   RequiredComponents   `json:"required_components"`
	AuthorizedComponents AuthorizedComponents `json:"authorized_components"`
}

type CollidingRefs struct {
	control.Toggle
}

type OutdatedIncludes struct {
	control.Toggle
}

type ForbiddenVersions struct {
	control.Toggle

	ForbiddenVersions []string `json:"forbidden_versions,omitzero"`

	DefaultBranchIsForbiddenVersion bool `json:"default_branch_is_forbidden_version"`
}

type PinnedIncludes struct {
	control.Toggle

	TrustedSources []string `json:"trusted_sources,omitzero"`

	TrustSameGroup bool `json:"trust_same_group"`
}

type RequiredTemplates struct {
	control.Toggle
	control.Required
}

type RequiredComponents struct {
	control.Toggle
	control.Required
}

type AuthorizedComponents struct {
	control.Toggle

	TrustedComponents []string `json:"trusted_components,omitzero"`

	TrustSameGroupComponents bool `json:"trust_same_group_components"`

	TrustSameInstanceComponents bool `json:"trust_same_instance_components"`

	TrustGitLabOfficialComponents bool `json:"trust_gitlab_official_components"`
}

func defaultInclude() Include {
	return Include{
		Enabled: true,
		CollidingRefs: CollidingRefs{
			Enabled: true,
		},
		Outdated: OutdatedIncludes{
			Enabled: true,
		},
		ForbiddenVersions: ForbiddenVersions{
			Enabled: true,
			ForbiddenVersions: []string{
				"latest",
				"~latest",
				"main",
				"master",
				"HEAD",
			},
			DefaultBranchIsForbiddenVersion: true,
		},
		Pinned: PinnedIncludes{
			Enabled:        true,
			TrustedSources: []string{"gitlab.com/components/*", "gitlab.com/gitlab-org/*"},
			TrustSameGroup: true,
		},
		RequiredTemplates: RequiredTemplates{
			Required: control.Required{RequiredGroups: [][]string{}},
		},
		RequiredComponents: RequiredComponents{
			Required: control.Required{RequiredGroups: [][]string{}},
		},
		AuthorizedComponents: AuthorizedComponents{
			Enabled:                       true,
			TrustedComponents:             []string{"gitlab.com/getplumber/*"},
			TrustSameGroupComponents:      true,
			TrustSameInstanceComponents:   true,
			TrustGitLabOfficialComponents: true,
		},
	}
}

func include() control.Control {
	return control.Control{
		Name:        "ci.include",
		Description: "What the pipeline includes: where the templates and components come from, their versions, and the ones it must have.",
		Issues: append(control.CollidingRefsIssues("GL-CI-INCLUDE-1"),
			control.Issue{
				Code:        "GL-CI-INCLUDE-2",
				OldCode:     "ISSUE-403",
				Setting:     "outdated",
				Severity:    control.SeverityLow,
				Convention:  true,
				Title:       "Outdated template",
				Fix:         "update the include to the latest version",
				OWASP:       control.OWASPDependencyChain,
				Description: "An included CI/CD component or template is not using the latest available version. Outdated versions may miss security patches, bug fixes, or improvements.",
				Remediation: "Update the include to use the latest version. Check the component/template repository for the latest release and update the version reference in your .gitlab-ci.yml.",
				Role:        control.RoleHygiene,
			},
			control.Issue{
				Code:        "GL-CI-INCLUDE-3",
				OldCode:     "ISSUE-404",
				Setting:     "forbidden_versions",
				Severity:    control.SeverityMedium,
				Title:       "Forbidden include version",
				Fix:         "use a version that your rules allow",
				OWASP:       control.OWASPDependencyChain,
				CWE:         control.CWE494,
				Description: "An included CI/CD component or template uses a version that is explicitly forbidden (e.g., a mutable branch reference like 'main' instead of a tagged version).",
				Remediation: "Replace the forbidden version with an authorized version format. Use semantic version tags (e.g., '1.2.3' or '~latest') instead of branch names or mutable references as configured in .plumber.yaml.",
				Role:        control.RoleEntry,
				EntryKind:   control.EntryMutableDependency,
			},
			control.Issue{
				Code:        "GL-CI-INCLUDE-4",
				OldCode:     "ISSUE-405",
				Setting:     "required_templates",
				Severity:    control.SeverityHigh,
				Convention:  true,
				Title:       "Missing required template",
				Fix:         "include the required template",
				Description: "A CI/CD template required by the configuration is not included in the pipeline. This means a mandatory workflow step is missing.",
				Remediation: "Add the required template to your .gitlab-ci.yml using 'include:' with the template path specified in your .plumber.yaml under gitlab.ci.include.required_templates.",
				Role:        control.RoleGate,
			},
			control.Issue{
				Code:        "GL-CI-INCLUDE-5",
				OldCode:     "ISSUE-406",
				Setting:     "required_templates",
				Severity:    control.SeverityMedium,
				Convention:  true,
				Title:       "Forbidden override of required template",
				Fix:         "remove what overrides the jobs of the template",
				Description: "A required CI/CD template is included but some of its job keys are overridden locally, which may alter the intended behavior.",
				Remediation: "Remove the local overrides on the template's jobs. If customization is needed, check if the template provides variables for configuration instead of overriding job keys directly.",
				Role:        control.RoleHygiene,
			},
			control.Issue{
				Code:        "GL-CI-INCLUDE-6",
				OldCode:     "ISSUE-408",
				Setting:     "required_components",
				Severity:    control.SeverityHigh,
				Convention:  true,
				Title:       "Missing required component",
				Fix:         "include the required component",
				Description: "A CI/CD component required by the configuration is not included in the pipeline. This means a mandatory compliance check or security scan is missing.",
				Remediation: "Add the required component to your .gitlab-ci.yml using 'include:' with the component path specified in your .plumber.yaml under gitlab.ci.include.required_components.",
				Role:        control.RoleGate,
			},
			control.Issue{
				Code:        "GL-CI-INCLUDE-7",
				OldCode:     "ISSUE-409",
				Setting:     "required_components",
				Severity:    control.SeverityMedium,
				Convention:  true,
				Title:       "Forbidden override of required component",
				Fix:         "remove what overrides the jobs of the component",
				Description: "A required CI/CD component is included but some of its job keys are overridden locally, which may alter the intended behavior of the compliance check.",
				Remediation: "Remove the local overrides on the component's jobs. If customization is needed, check if the component provides input variables for configuration instead of overriding job keys directly.",
				Role:        control.RoleHygiene,
			},
			control.Issue{
				Code:        "GL-CI-INCLUDE-8",
				OldCode:     "ISSUE-414",
				Setting:     "authorized_components",
				Severity:    control.SeverityHigh,
				Convention:  true,
				Title:       "Untrusted GitLab CI/CD component source",
				Fix:         "use a component from a trusted source, or add this one to trusted_components",
				OWASP:       control.OWASPDependencyChain,
				CWE:         control.CWE829,
				Description: "A GitLab CI/CD component is included from a source that is not trusted: not on an explicit allowlist, not under the scanned project's own namespace, not on the same GitLab instance (when that trust is enabled), and not one of GitLab's official namespaces on gitlab.com (when that trust is enabled). Components run arbitrary code with the job's full context (variables, secrets, CI_JOB_TOKEN), so an untrusted source increases supply chain attack risk.",
				Remediation: "Include components only from a trusted source: add it to .plumber.yaml under gitlab.ci.include.authorized_components.trusted_components, or rely on trust_same_group_components / trust_same_instance_components if it already lives in your own namespace or instance, or on trust_gitlab_official_components for GitLab's official gitlab.com/components/* and gitlab.com/gitlab-org/* components.",
				Role:        control.RoleHygiene,
			},
			control.Issue{
				Code:        "GL-CI-INCLUDE-9",
				Setting:     "pinned",
				Severity:    control.SeverityHigh,
				Title:       "Remote include without integrity",
				Fix:         "add integrity: with the SHA256 hash of the file",
				OWASP:       control.OWASPDependencyChain,
				CWE:         control.CWE494,
				Description: "The pipeline includes a file from a URL and doesn't check its content. Whoever controls the URL can change the file at any time, and the file can add jobs that read every secret of the pipeline.",
				Remediation: "Add `integrity` with the SHA256 hash of the file, such as `integrity: sha256-<base64>`. The pipeline then fails when the file changes. Or copy the file into the project and use `include: local`.",
				Role:        control.RoleEntry,
				EntryKind:   control.EntryMutableDependency,
			},
			control.Issue{
				Code:        "GL-CI-INCLUDE-10",
				Setting:     "pinned",
				Severity:    control.SeverityHigh,
				Title:       "Include not pinned to a commit",
				Fix:         "use the full commit SHA of the include",
				OWASP:       control.OWASPDependencyChain,
				CWE:         control.CWE494,
				Description: "The pipeline includes a component or a file of another project by a tag, a branch or a partial version. The owner of that project can move it to other code, and that code can add jobs that read every secret of the pipeline.",
				Remediation: "Use the full commit SHA, such as `gitlab.com/group/project/component@<40 characters>`, or `ref: <40 characters>` with `include: project`. Keep the version in a comment, so that people and update tools can read it.",
				Role:        control.RoleEntry,
				EntryKind:   control.EntryMutableDependency,
			},
		),
	}
}
