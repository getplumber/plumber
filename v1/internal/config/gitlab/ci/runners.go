package ci

import "github.com/getplumber/plumber/v1/internal/config/control"

type Runners struct {
	control.Toggle

	AuthorizedRunners control.AuthorizedRunners `json:"authorized_runners"`
}

func defaultRunners() Runners {
	return Runners{
		Enabled: true,
	}
}

func runners() control.Control {
	return control.Control{
		Name:        "ci.runners",
		Description: "The runners the jobs run on.",
		Issues:      control.AuthorizedRunnersIssues("GL-CI-RUNNERS-1", "GL-CI-RUNNERS-2"),
	}
}
