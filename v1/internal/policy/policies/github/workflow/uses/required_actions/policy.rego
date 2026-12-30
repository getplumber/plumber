# METADATA
# title: The workflows must use the required actions
# description: |
#   The workflows, or what they import, must use every action and reusable
#   workflow of at least one group of required_groups, at any ref. An
#   owner/repository entry also accepts the actions and workflows inside that
#   repository. An entry with a ref is never met. The input gives each entry
#   in the case of the names in uses, and how many imports and workflows weren't
#   read.
package github.workflow.uses.required_actions

import data.lib.required

# METADATA
# title: Required action missing
# entrypoint: true
# description: The workflows use none of the groups of required actions (GH-WORKFLOW-USES-2).
deny contains {
	"code": "GH-WORKFLOW-USES-2",
	"file": "",
	"line": 0,
	"message": concat("", [
		"The workflows use none of the required actions and reusable workflows: ",
		$"they miss {missing}.",
		_unread(input.unread, "imports"),
		_unread(input.unread_workflows, "workflows"),
	]),
} if {
	groups := input.config.required_groups
	missing := required.missing(groups, {entry | some entry in required.listed(groups); _used(entry)})
}

_used(entry) if {
	not contains(entry, "@")
	some name in input.uses
	_within(name, input.folded[entry])
}

_within(name, wanted) if name == wanted

_within(name, wanted) if startswith(name, $"{wanted}/")

_unread(0, _) := ""

_unread(n, files) := $" The run didn't read {n} of the {files}, which may use them." if n > 0
