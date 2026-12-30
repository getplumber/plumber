package workflow

import "github.com/getplumber/plumber/v1/internal/config/setting"

type Env struct {
	setting.Toggle

	DebugTrace setting.DebugTrace `json:"debug_trace"`
}

func defaultEnv() Env {
	return Env{
		Enabled: true,
		DebugTrace: setting.DebugTrace{
			Enabled:            true,
			ForbiddenVariables: []string{"ACTIONS_STEP_DEBUG", "ACTIONS_RUNNER_DEBUG"},
		},
	}
}
