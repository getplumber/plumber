package repository

import "github.com/getplumber/plumber/v1/pkg/config/control"

type Repository struct {
	Protection Protection `json:"protection"`
}

func Default() Repository {
	return Repository{
		Protection: defaultProtection(),
	}
}

func Controls() []control.Control {
	return []control.Control{protection()}
}
