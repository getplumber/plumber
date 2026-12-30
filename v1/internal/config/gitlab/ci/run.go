package ci

import "github.com/getplumber/plumber/v1/internal/config/setting"

type Run struct {
	setting.Toggle

	AuthorizedFunctions AuthorizedFunctions `json:"authorized_functions"`
}

type AuthorizedFunctions struct {
	setting.Toggle

	TrustedFunctions []string `json:"trusted_functions,omitzero"`

	TrustSameGroupFunctions bool `json:"trust_same_group_functions"`
}

func defaultRun() Run {
	return Run{
		Enabled: true,
		AuthorizedFunctions: AuthorizedFunctions{
			Enabled:                 true,
			TrustedFunctions:        []string{},
			TrustSameGroupFunctions: true,
		},
	}
}
