# METADATA
# title: Include refs must not collide
# description: |
#   A component or project include must not pin a ref that is both a tag and
#   a branch of its project: GitLab takes the tag today, but the branch can
#   take its place. The analyzer asks GitLab about each pinned ref.
package gitlab.ci.include.colliding_refs

# METADATA
# title: Colliding ref
# entrypoint: true
# description: An include pins a ref that is both a tag and a branch of its project (GL-CI-INCLUDE-1).
deny contains {
	"code": "GL-CI-INCLUDE-1",
	"file": inc.file,
	"line": inc.line,
	"message": $"The include `{inc.location}` pins the ref `{inc.ref}`, {_both}",
} if {
	some inc in input.includes
	inc.branch
	inc.tag
}

_both := "which resolves as both a tag and a branch in the source project."
