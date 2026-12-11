package gitlab

import "github.com/getplumber/plumber/v1/pkg/config/control"

type Functions struct {
	control.Toggle

	AuthorizedSources FunctionAuthorizedSources `json:"authorized_sources"`
}

type FunctionAuthorizedSources struct {
	control.Toggle

	TrustedFunctions []string `json:"trusted_functions,omitzero"`

	TrustSameGroupFunctions bool `json:"trust_same_group_functions"`
}

func defaultFunctions() Functions {
	return Functions{
		Enabled: true,
		AuthorizedSources: FunctionAuthorizedSources{
			Enabled:                 true,
			TrustedFunctions:        []string{},
			TrustSameGroupFunctions: true,
		},
	}
}
