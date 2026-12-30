package workflow

import "github.com/getplumber/plumber/v1/internal/config/control"

type Env struct {
	control.Toggle

	DebugTrace DebugTrace `json:"debug_trace"`
}

type DebugTrace struct {
	control.Toggle

	ForbiddenVariables []string `json:"forbidden_variables,omitzero"`
}

func defaultEnv() Env {
	return Env{
		Enabled: true,
		DebugTrace: DebugTrace{
			Enabled:            true,
			ForbiddenVariables: []string{"ACTIONS_STEP_DEBUG", "ACTIONS_RUNNER_DEBUG"},
		},
	}
}

func env() control.Control {
	return control.Control{
		Name:        "workflow.env",
		Description: "The environment variables the workflows set.",
		Issues:      control.DebugTraceIssues("GH-WORKFLOW-ENV-1"),
	}
}
