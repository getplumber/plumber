// Package need names what the checks of the mise analyzer can ask for.
package need

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/model"
	"github.com/getplumber/plumber/v1/internal/check"
)

var (
	Configs        = check.Need{Name: "configs", Paths: model.ConfigPatterns, Offline: true}
	Lockfiles      = check.Need{Name: "lockfiles", Paths: model.LockfilePatterns, Offline: true}
	LocalLockfiles = check.Need{Name: "local_lockfiles", Paths: model.LockfilePatterns, Offline: true}
	Tasks          = check.Need{Name: "tasks", Paths: model.TaskPatterns, Offline: true}
	ToolVersions   = check.Need{Name: "tool_versions", Paths: []string{model.ToolVersionsName}, Offline: true}
)
