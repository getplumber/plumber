# METADATA
# title: Plumber
# description: |
#   The entrypoint of every analysis. The input is {analyzer, document,
#   controls}: the analyzer's name (github-actions or gitlab-ci), its typed
#   document, and the controls to run. Each control has a name, such as
#   container, and the checks to run. Each check has a name, such as
#   forbidden_tags, and a config. Its policy is the package
#   <provider>.<analyzer>.<control>.<check>, such as
#   github.actions.container.forbidden_tags, which runs once, with the
#   document as its input and the check's config as input.config.
package plumber

# METADATA
# title: Findings of the GitHub Actions controls
# entrypoint: true
# description: |
#   The findings of every check of every control in the list, each with its
#   control set to the control's name (container).
#   There is one rule per analyzer: a data[analyzer] lookup could reach
#   data.plumber itself, which the compiler rejects as recursive.
deny contains object.union(finding, {"control": control.name}) if {
	input.analyzer == "github-actions"
	some control in input.controls
	some check in control.checks

	# A policy reads the document as its input, with its configuration as
	# input.config, and this is the one place that builds that input.
	# regal ignore:with-outside-test-context
	some finding in data.github.actions[control.name][check.name].deny with input as _policy_input(check.config)
}

# METADATA
# title: Findings of the GitLab CI controls
# description: The same as the GitHub Actions rule, for a GitLab CI input.
deny contains object.union(finding, {"control": control.name}) if {
	input.analyzer == "gitlab-ci"
	some control in input.controls
	some check in control.checks

	# As in the GitHub Actions rule: this builds the policy's input.
	# regal ignore:with-outside-test-context
	some finding in data.gitlab.ci[control.name][check.name].deny with input as _policy_input(check.config)
}

_policy_input(config) := object.union(input.document, {"config": config})
