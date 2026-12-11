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
