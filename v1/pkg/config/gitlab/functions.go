package gitlab

import "github.com/getplumber/plumber/v1/pkg/config/control"

type Functions struct {
	MustComeFromAuthorizedSources *FunctionMustComeFromAuthorizedSources `json:"must_come_from_authorized_sources,omitzero"`
}

type FunctionMustComeFromAuthorizedSources struct {
	control.Toggle

	TrustedFunctions []string `json:"trusted_functions,omitzero"`

	TrustSameGroupFunctions bool `json:"trust_same_group_functions"`
}

func defaultFunctions() Functions {
	return Functions{
		MustComeFromAuthorizedSources: &FunctionMustComeFromAuthorizedSources{
			Toggle:                  control.Toggle{Enabled: true},
			TrustedFunctions:        []string{},
			TrustSameGroupFunctions: true,
		},
	}
}
