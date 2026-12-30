package workflow

import "github.com/getplumber/plumber/v1/internal/config/setting"

type Env struct {
	setting.Toggle

	DebugTrace DebugTrace `json:"debug_trace"`
}

type DebugTrace struct {
	setting.Toggle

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
