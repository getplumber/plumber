# METADATA
# title: Actions must come from an authorized source
# description: |
#   A step or a job must use an action or a reusable workflow that one of the
#   settings authorizes: GitHub's own owners, the owner of the analyzed
#   repository, the patterns of trusted_github_actions, or, for an action,
#   enough stars.
package github.workflow.uses.authorized_sources

import data.github.workflow.uses.references

# METADATA
# title: Unauthorized source
# entrypoint: true
# description: A step or a call uses an action no setting authorizes (GH-WORKFLOW-USES-7).
deny contains {
	"code": "GH-WORKFLOW-USES-7",
	"file": ref.file,
	"line": ref.line,
	"job": ref.job,
	"message": $"{references.subject(ref)}, whose source isn't authorized.",
} if {
	some ref in input.references
	ref.repository != ""
	references.external(ref, input.repository)
	not _authorized(ref)
}

_authorized(ref) if {
	input.config.trust_github_official_actions
	references.official(ref.owner)
}

_authorized(ref) if {
	input.config.trust_same_org_actions
	startswith(input.repository, $"{ref.owner}/")
}

_authorized(ref) if {
	some pattern in input.config.trusted_github_actions
	glob.match(pattern, ["/"], ref.repository)
}

_authorized(ref) if {
	not ref.workflow
	input.config.minimum_stars > 0
	input.repositories[ref.repository].stargazerCount >= input.config.minimum_stars
}
