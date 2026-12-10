package gitlab

import "github.com/getplumber/plumber/v1/pkg/config/control"

// Functions holds the functions controls.
type Functions struct {
	MustComeFromAuthorizedSources *FunctionMustComeFromAuthorizedSources `json:"must_come_from_authorized_sources,omitzero"`
}

// FunctionMustComeFromAuthorizedSources is the configuration of the control
// functions.must_come_from_authorized_sources. Verifies that every CI/CD
// function referenced by a job's run: steps comes from a trusted source: an
// allowlisted pattern or the project's own root namespace on the same GitLab
// instance.
type FunctionMustComeFromAuthorizedSources struct {
	control.Toggle

	// Lists function sources that are always allowed; each entry is matched as
	// literal text against the func: reference and supports wildcards.
	TrustedFunctions []string `json:"trusted_functions,omitzero"`

	// Trusts function references hosted on the scanned GitLab instance under
	// the project's root namespace.
	TrustSameGroupFunctions bool `json:"trust_same_group_functions"`
}

// defaultFunctions returns the functions controls of the built-in default.
func defaultFunctions() Functions {
	return Functions{
		MustComeFromAuthorizedSources: &FunctionMustComeFromAuthorizedSources{
			Toggle:                  control.Toggle{Enabled: true},
			TrustedFunctions:        []string{},
			TrustSameGroupFunctions: true,
		},
	}
}
