// Package need names what the checks of the github analyzer can ask for.
package need

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/check"
)

var (
	Workflows = check.Need{Name: "workflows", Paths: []string{"/" + model.WorkflowsDir + "/*"}, Offline: true}
	Imports   = check.Need{Name: "imports", Paths: model.ActionFiles, Offline: true}
	Lockfile  = check.Need{Name: "lockfile", Paths: []string{"/" + model.LockfilePath}, Offline: true}

	Sources = check.Need{
		Name: "sources", Offline: true,
		Paths: append([]string{"/" + model.Dockerfile}, model.RootPaths(model.EntryPoints)...),
	}

	Repositories = check.Need{Name: "repositories"}
	Revisions    = check.Need{Name: "revisions"}
	Advisories   = check.Need{Name: "advisories"}

	Branches = check.Need{Name: "branches"}
	Rulesets = check.Need{Name: "rulesets"}
	Tags     = check.Need{Name: "tags"}

	Environments   = check.Need{Name: "environments"}
	WorkflowStates = check.Need{Name: "workflow states"}
)

func WithPaths(needs ...check.Need) []check.Need {
	return append(needs, check.Optional(Environments), check.Optional(WorkflowStates))
}
