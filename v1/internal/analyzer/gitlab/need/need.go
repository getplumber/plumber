// Package need names what the checks of the gitlab analyzer can ask for.
package need

import "github.com/getplumber/plumber/v1/internal/check"

var (
	Pipeline          = check.Need{Name: "pipeline", Offline: true}
	Includes          = check.Need{Name: "all includes", Offline: true}
	VariableValues    = check.Need{Name: "variables"}
	Project           = check.Need{Name: "project"}
	Registry          = check.Need{Name: "registry address"}
	IncludeRefs       = check.Need{Name: "refs"}
	Scripts           = check.Need{Name: "scripts", Offline: true}
	IncludeVersions   = check.Need{Name: "versions"}
	VariableSettings  = check.Need{Name: "variable list"}
	ProtectedBranches = check.Need{Name: "protected branches"}
	Branches          = check.Need{Name: "branches"}
	ProtectedTags     = check.Need{Name: "protected tags"}
	Tags              = check.Need{Name: "tag list"}
	ApprovalRules     = check.Need{Name: "approval rules"}
	ApprovalSettings  = check.Need{Name: "approval settings"}
	MergeSettings     = check.Need{Name: "merge settings"}
	CacheSettings     = check.Need{Name: "cache settings"}
	Members           = check.Need{Name: "members"}
	PolicyProject     = check.Need{Name: "security policy project"}
)

func WithPaths(needs ...check.Need) []check.Need {
	return append(needs, check.Optional(VariableSettings))
}
