package gitlab

import "github.com/getplumber/plumber/v1/pkg/config/control"

type Variables struct {
	MustBeProtected *MustBeProtected `json:"must_be_protected,omitzero"`
	MustBeMasked    *MustBeMasked    `json:"must_be_masked,omitzero"`
}

type MustBeProtected struct {
	control.Toggle
}

type MustBeMasked struct {
	control.Toggle
}

func defaultVariables() Variables {
	return Variables{
		MustBeProtected: &MustBeProtected{},
		MustBeMasked:    &MustBeMasked{},
	}
}
