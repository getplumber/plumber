package project

import "github.com/getplumber/plumber/v1/internal/config/setting"

type Variables struct {
	setting.Toggle

	Protected ProtectedVariables `json:"protected"`
	Masked    MaskedVariables    `json:"masked"`
}

type ProtectedVariables struct {
	setting.Toggle
}

type MaskedVariables struct {
	setting.Toggle
}

func defaultVariables() Variables {
	return Variables{
		Enabled:   true,
		Protected: ProtectedVariables{Enabled: true},
	}
}
