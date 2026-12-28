# METADATA
# title: CI/CD components must come from authorized sources
# description: |
#   Each component the pipeline includes must match one of
#   config.trusted_components, live under the project's top-level group on
#   its GitLab host, live on that host when it isn't gitlab.com, where
#   anyone can publish, or live in one of GitLab's official namespaces on
#   gitlab.com, as the settings allow. A source that still holds a
#   variable, or has a `.` or `..` segment, is never trusted. The patterns
#   are globs read with glob.match, as the old CLI read them.
package gitlab.ci.include.authorized_components

# METADATA
# title: Untrusted component source
# entrypoint: true
# description: A component comes from a source the configuration doesn't trust (GL-CI-INCLUDE-8).
deny contains {
	"code": "GL-CI-INCLUDE-8",
	"file": c.file,
	"line": c.line,
	"message": $"The component `{c.source}` comes from an untrusted source.",
} if {
	some c in input.components
	c.source != ""
	not c.canonical in _authorized
}

_authorized contains c.canonical if {
	some c in _candidates
	some pattern in input.config.trusted_components
	glob.match(pattern, null, c.canonical)
}

_authorized contains c.canonical if {
	input.config.trust_same_group_components
	input.host != ""
	input.group != ""
	some c in _candidates
	startswith(c.canonical, $"{input.host}/{input.group}/")
}

_authorized contains c.canonical if {
	input.config.trust_same_instance_components
	not input.host in {"", "gitlab.com"}
	some c in _candidates
	startswith(c.canonical, $"{input.host}/")
}

_authorized contains c.canonical if {
	input.config.trust_gitlab_official_components
	some c in _candidates
	some prefix in {"gitlab.com/components/", "gitlab.com/gitlab-org/"}
	startswith(c.canonical, prefix)
}

_candidates contains c if {
	some c in input.components
	not c.variable
	not c.dot_segment
}
