package workflow

import "github.com/getplumber/plumber/v1/internal/config/setting"

type Syntax struct {
	setting.Toggle

	InvalidWorkflows InvalidWorkflows `json:"invalid_workflows"`
}

type InvalidWorkflows struct {
	setting.Toggle
}

func defaultSyntax() Syntax {
	return Syntax{
		Enabled: true,
		InvalidWorkflows: InvalidWorkflows{
			Enabled: true,
		},
	}
}
