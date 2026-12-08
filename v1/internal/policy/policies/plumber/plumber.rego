# METADATA
# title: Plumber
# description: |
#   The entrypoint of every analysis. The input is {provider, document,
#   controls}: the provider's name (github or gitlab), its typed document, and
#   the controls to run. Each control has a path, such as
#   container.image_must_not_use_forbidden_tags, the package of its policy
#   under the provider, and a config. Each control runs once, with the
#   document as its input and its config as input.config.
package plumber

# METADATA
# title: Findings of the GitHub controls
# entrypoint: true
# description: |
#   The findings of every control in the list, each with its control set to
#   the control's path (container.image_must_not_use_forbidden_tags).
#   There is one rule per provider: a data[provider] lookup could reach
#   data.plumber itself, which the compiler rejects as recursive.
deny contains object.union(finding, {"control": control.path}) if {
	input.provider == "github"
	some control in input.controls
	[group, name] := split(control.path, ".")

	# A policy reads the document as its input, with its configuration as
	# input.config, and this is the one place that builds that input.
	# regal ignore:with-outside-test-context
	some finding in data.github[group][name].deny with input as _policy_input(control.config)
}

# METADATA
# title: Findings of the GitLab controls
# description: The same as the GitHub rule, for a GitLab input.
deny contains object.union(finding, {"control": control.path}) if {
	input.provider == "gitlab"
	some control in input.controls
	[group, name] := split(control.path, ".")

	# As in the GitHub rule: this builds the policy's input.
	# regal ignore:with-outside-test-context
	some finding in data.gitlab[group][name].deny with input as _policy_input(control.config)
}

# _policy_input is the input of a control's policy: the document, with the
# control's configuration as config.
_policy_input(config) := object.union(input.document, {"config": config})
