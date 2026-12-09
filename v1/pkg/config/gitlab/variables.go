package gitlab

import "github.com/getplumber/plumber/v1/pkg/config/control"

// Variables holds the variables controls.
type Variables struct {
	MustBeProtected *MustBeProtected `json:"must_be_protected,omitzero"`
	MustBeMasked    *MustBeMasked    `json:"must_be_masked,omitzero"`
}

// MustBeProtected is the configuration of the control
// variables.must_be_protected. Verifies that CI/CD settings variables are
// marked protected so they are not exposed to pipelines running on unprotected
// branches.
type MustBeProtected struct {
	control.Toggle
}

// MustBeMasked is the configuration of the control variables.must_be_masked.
// Verifies that CI/CD settings variables are masked so their values do not
// print in job logs.
type MustBeMasked struct {
	control.Toggle
}

// defaultVariables returns the variables controls of the built-in default.
func defaultVariables() Variables {
	return Variables{
		MustBeProtected: &MustBeProtected{},
		MustBeMasked:    &MustBeMasked{},
	}
}
