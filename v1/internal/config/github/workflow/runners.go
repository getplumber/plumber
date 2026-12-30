package workflow

import "github.com/getplumber/plumber/v1/internal/config/setting"

type Runners struct {
	setting.Toggle

	AuthorizedRunners setting.AuthorizedRunners `json:"authorized_runners"`
}

func defaultRunners() Runners {
	return Runners{
		Enabled: true,
	}
}
