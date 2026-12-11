package gitlab

import "github.com/getplumber/plumber/v1/pkg/config/control"

type Components struct {
	control.Toggle

	AuthorizedSources ComponentAuthorizedSources `json:"authorized_sources"`
}

type ComponentAuthorizedSources struct {
	control.Toggle

	TrustedComponents []string `json:"trusted_components,omitzero"`

	TrustSameGroupComponents bool `json:"trust_same_group_components"`

	TrustSameInstanceComponents bool `json:"trust_same_instance_components"`

	TrustGitLabOfficialComponents bool `json:"trust_gitlab_official_components"`
}

func defaultComponents() Components {
	return Components{
		Enabled: true,
		AuthorizedSources: ComponentAuthorizedSources{
			Enabled:                       true,
			TrustedComponents:             []string{"gitlab.com/getplumber/*"},
			TrustSameGroupComponents:      true,
			TrustSameInstanceComponents:   true,
			TrustGitLabOfficialComponents: true,
		},
	}
}

func components() control.Control {
	return control.Control{
		Name:        "components",
		Description: "Where the CI/CD components come from.",
		Checks: []control.Check{
			{
				ID:          "CTRL-414",
				Name:        "authorized_sources",
				Title:       "Components must come from authorized sources",
				Description: "Verifies that every CI/CD component the pipeline includes comes from a trusted source: an allowlisted pattern, the project's own root namespace, or the same GitLab instance.",
				Issues: []control.Issue{
					{
						Code:        "ISSUE-414",
						Severity:    control.SeverityHigh,
						Title:       "Untrusted GitLab CI/CD component source",
						Description: "A GitLab CI/CD component is included from a source that is not trusted: not on an explicit allowlist, not under the scanned project's own namespace, not on the same GitLab instance (when that trust is enabled), and not one of GitLab's official namespaces on gitlab.com (when that trust is enabled). Components run arbitrary code with the job's full context (variables, secrets, CI_JOB_TOKEN), so an untrusted source increases supply chain attack risk.",
						Remediation: "Include components only from a trusted source: add it to .plumber.yaml under gitlab.components.authorized_sources.trusted_components, or rely on trust_same_group_components / trust_same_instance_components if it already lives in your own namespace or instance, or on trust_gitlab_official_components for GitLab's official gitlab.com/components/* and gitlab.com/gitlab-org/* components.",
						Role:        control.RoleHygiene,
					},
				},
			},
		},
	}
}
