package need

import "github.com/getplumber/plumber/v1/internal/check"

var (
	Pipeline          = check.Need{Name: "pipeline", Offline: true}
	Variables         = check.Need{Name: "variables"}
	Project           = check.Need{Name: "project"}
	Refs              = check.Need{Name: "refs"}
	Scripts           = check.Need{Name: "scripts", Offline: true}
	Versions          = check.Need{Name: "versions"}
	SettingsVariables = check.Need{Name: "variable list"}
)
