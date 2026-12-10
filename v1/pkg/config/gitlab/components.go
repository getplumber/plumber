package gitlab

import "github.com/getplumber/plumber/v1/pkg/config/control"

type Components struct {
	MustComeFromAuthorizedSources *ComponentMustComeFromAuthorizedSources `json:"must_come_from_authorized_sources,omitzero"`
}

type ComponentMustComeFromAuthorizedSources struct {
	control.Toggle

	TrustedComponents []string `json:"trusted_components,omitzero"`

	TrustSameGroupComponents bool `json:"trust_same_group_components"`

	TrustSameInstanceComponents bool `json:"trust_same_instance_components"`

	TrustGitLabOfficialComponents bool `json:"trust_gitlab_official_components"`
}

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
