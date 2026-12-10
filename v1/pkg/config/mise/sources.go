package mise

import "github.com/getplumber/plumber/v1/pkg/config/control"

type Sources struct {
	control.Toggle

	TrustedTools []string `json:"trusted_tools,omitzero"`

	TrustedRegistries *[]string `json:"trusted_registries,omitzero"`

	TrustedReplacement []string `json:"trusted_replacement,omitzero"`

	TrustedOptions []string `json:"trusted_options,omitzero"`
}

func defaultSources() Sources {
	return Sources{}
}
