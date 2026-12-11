package gitlab

import "github.com/getplumber/plumber/v1/pkg/config/control"

type Variables struct {
	control.Toggle

	Protected ProtectedVariables `json:"protected"`
	Masked    MaskedVariables    `json:"masked"`
}

type ProtectedVariables struct {
	control.Toggle
}

type MaskedVariables struct {
	control.Toggle
}

func defaultVariables() Variables {
	return Variables{
		Enabled:   true,
		Protected: ProtectedVariables{},
		Masked:    MaskedVariables{},
	}
}
