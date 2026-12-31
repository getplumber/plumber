// Package need names what the checks of the gitlab analyzer can ask for.
package need

import "github.com/getplumber/plumber/v1/internal/check"

var (
	Reporter   = check.Right{Name: "read_api scope, Reporter role (no role if public)", EveryRun: true}
	Developer  = check.Right{Name: "read_api scope, Developer role, read access to the policy project"}
	Maintainer = check.Right{Name: "read_api scope, Maintainer role"}
	GroupOwner = check.Right{Name: "read_api scope, Maintainer role, Owner role on the groups"}
)

var (
	Pipeline          = check.Need{Name: "pipeline", Right: Reporter, Offline: true}
	Includes          = check.Need{Name: "all includes", Right: Reporter, Offline: true}
	VariableValues    = check.Need{Name: "variables", Right: GroupOwner}
	Project           = check.Need{Name: "project", Right: Reporter}
	Registry          = check.Need{Name: "registry address", Right: Reporter}
	IncludeRefs       = check.Need{Name: "refs", Right: Reporter}
	Scripts           = check.Need{Name: "scripts", Right: Reporter, Offline: true}
	IncludeVersions   = check.Need{Name: "versions", Right: Reporter}
	VariableSettings  = check.Need{Name: "variable list", Right: Maintainer}
	ProtectedBranches = check.Need{Name: "protected branches", Right: Reporter}
	Branches          = check.Need{Name: "branches", Right: Reporter}
	ProtectedTags     = check.Need{Name: "protected tags", Right: Maintainer}
	Tags              = check.Need{Name: "tag list", Right: Reporter}
	ApprovalRules     = check.Need{Name: "approval rules", Right: Reporter}
	ApprovalSettings  = check.Need{Name: "approval settings", Right: Maintainer}
	MergeSettings     = check.Need{Name: "merge settings", Right: Reporter}
	CacheSettings     = check.Need{Name: "cache settings", Right: Maintainer}
	Members           = check.Need{Name: "members", Right: Reporter}
	PolicyProject     = check.Need{Name: "security policy project", Right: Developer}
)

func WithPaths(needs ...check.Need) []check.Need {
	return append(needs, check.Optional(VariableSettings))
}
