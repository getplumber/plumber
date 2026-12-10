package gitlab

import "github.com/getplumber/plumber/v1/pkg/config/control"

// Components holds the components controls.
type Components struct {
	MustComeFromAuthorizedSources *ComponentMustComeFromAuthorizedSources `json:"must_come_from_authorized_sources,omitzero"`
}

// ComponentMustComeFromAuthorizedSources is the configuration of the control
// components.must_come_from_authorized_sources. Verifies that every CI/CD
// component the pipeline includes comes from a trusted source: an allowlisted
// pattern, the project's own root namespace, or the same GitLab instance.
type ComponentMustComeFromAuthorizedSources struct {
	control.Toggle

	// Lists component sources that are always allowed; each entry is matched
	// against the resolved component source and supports wildcards.
	TrustedComponents []string `json:"trusted_components,omitzero"`

	// Trusts components hosted under the scanned project's root namespace on
	// the same GitLab instance.
	TrustSameGroupComponents bool `json:"trust_same_group_components"`

	// Trusts any component hosted on the same GitLab instance as the scanned
	// project; always off on gitlab.com.
	TrustSameInstanceComponents bool `json:"trust_same_instance_components"`

	// Trusts GitLab's own curated component namespaces on gitlab.com
	// (gitlab.com/components/*, gitlab.com/gitlab-org/*).
	TrustGitLabOfficialComponents bool `json:"trust_gitlab_official_components"`
}

// defaultComponents returns the components controls of the built-in default.
func defaultComponents() Components {
	return Components{
		MustComeFromAuthorizedSources: &ComponentMustComeFromAuthorizedSources{
			Toggle:                        control.Toggle{Enabled: true},
			TrustedComponents:             []string{"gitlab.com/getplumber/*"},
			TrustSameGroupComponents:      true,
			TrustSameInstanceComponents:   true,
			TrustGitLabOfficialComponents: true,
		},
	}
}
