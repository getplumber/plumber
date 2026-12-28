package workflow

import "github.com/getplumber/plumber/v1/pkg/config/control"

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
		Name:        "workflow.runners",
		Description: "The runners the jobs run on.",
		Issues:      control.AuthorizedRunnersIssues("GH-WORKFLOW-RUNNERS-1", "GH-WORKFLOW-RUNNERS-2"),
	}
}
