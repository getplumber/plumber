# METADATA
# title: Member quota
# description: |
#   The number of members with each role, and in total, must stay within the
#   bounds that are set. Bounds are inclusive, and one left out asserts
#   nothing.
package gitlab.project.members.quota

_outside contains [role, held, "above the quota maximum", bound] if {
	some role, held in input.members
	bound := input.config[$"{role}_max"]
	held > bound
}

_outside contains [role, held, "below the quota minimum", bound] if {
	some role, held in input.members
	bound := input.config[$"{role}_min"]
	held < bound
}

_noun(role) := object.get({"total": "member"}, role, role)

_plural(1) := ""

_plural(held) := "s" if held != 1

# METADATA
# title: Member count outside the quota
# entrypoint: true
# description: A role has more or fewer members than its bounds allow (GL-PROJECT-MEMBERS-1).
deny contains {
	"code": "GL-PROJECT-MEMBERS-1",
	"file": "",
	"line": 0,
	"message": $"The project has {held} {_noun(role)}{_plural(held)}, {side} of {bound}.",
} if {
	some [role, held, side, bound] in _outside
}
