// Package need names what the checks of the github analyzer can ask for.
package need

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/check"
)

var (
	ReadContents    = check.Right{Name: "Contents: read (not needed if public)", EveryRun: true}
	ReadActions     = check.Right{Name: "Actions: read (not needed if public)"}
	ReadProtections = check.Right{Name: "Contents: read (any token if public)"}
)

var (
	Workflows = check.Need{Name: "workflows", Right: ReadContents, Paths: []string{"/" + model.WorkflowsDir + "/*"}, Offline: true}
	Imports   = check.Need{Name: "imports", Right: ReadContents, Paths: model.ActionFiles, Offline: true}
	Lockfile  = check.Need{Name: "lockfile", Right: ReadContents, Paths: []string{"/" + model.LockfilePath}, Offline: true}

	Sources = check.Need{
		Name: "sources", Right: ReadContents, Offline: true,
		Paths: append([]string{"/" + model.Dockerfile}, model.RootPaths(model.EntryPoints)...),
	}

	Repositories = check.Need{Name: "repositories", Right: ReadContents}
	Revisions    = check.Need{Name: "revisions", Right: ReadContents}
	Advisories   = check.Need{Name: "advisories", Right: ReadContents}

	Branches = check.Need{Name: "branches", Right: ReadProtections}
	Rulesets = check.Need{Name: "rulesets", Right: ReadContents}
	Tags     = check.Need{Name: "tags", Right: ReadContents}

	Environments   = check.Need{Name: "environments", Right: ReadActions}
	WorkflowStates = check.Need{Name: "workflow states", Right: ReadActions}
)

func WithPaths(needs ...check.Need) []check.Need {
	return append(needs, check.Optional(Environments), check.Optional(WorkflowStates))
}
