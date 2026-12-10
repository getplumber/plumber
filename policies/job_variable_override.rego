# job-variable-override — flag jobs that define (and therefore
# override) a variable that should only live in the platform settings
# (GitLab CI/CD Settings > Variables, GitHub repository secrets, …).
# The authoritative list ships in .plumber.yaml under
# pipelineMustNotOverrideJobVariables.variables.
#
# The policy reads job.localVariables — the `variables:` block the
# project author wrote directly in .gitlab-ci.yml — never the merged
# Variables map. This way variables shipped by an upstream component
# or template stay out of scope (only the user's deliberate override
# matters), while a user-authored override on a job inherited from a
# component (e.g. `secret_detection: { variables: { SAST_DISABLED:
# true } }`) still fires. Mirrors the legacy raw-conf scan in
# controlGitlabPipelineJobVariablesOverride.go.
#
# Hidden jobs (names starting with a dot) are read here and nowhere else:
# this rule is about what the author wrote, and an override written in a
# template reaches the real job without ever appearing in that job's own
# `variables:` block. It counts only when a job that runs ends up with it:
# GitLab resolves `extends`, `!reference`, inputs and anchors, in the template
# as in the job, so the template's resolved value found in the job's, when the
# job does not declare the variable itself, is the proof, whatever the way it
# came. The authored block is never compared, it only says that the template is
# where the variable was written: what it holds may be the reference. A
# template nothing uses overrides nothing. Of two templates writing the same
# value, both are reported when a job inherits one: the rule prefers naming
# one place too many to missing the place the value came from.
package job_variable_override

import rego.v1

deny contains finding if {
	some [job, var_name] in _job_overrides
	finding := {
		"code":            "ISSUE-205",
		"severity":        "high",
		"message":         sprintf("Job `%s` overrides the controlled variable `%s` with %q.", [job.name, var_name, job.localVariables[var_name]]),
		"job":             job.name,
		"variableName":    var_name,
		"value":           job.localVariables[var_name],
		"valueProvenance": "ci_file",
		"location":        job.name,
	}
}

# Pipeline-level globals override the platform-only contract just as
# job-level definitions do. Emit once per protected variable defined
# at the global block. Reads localGlobalVariables — the user's raw
# `variables:` at the root of the CI file — so variables shipped by
# included templates or components don't false-positive. Mirrors the
# legacy rawConf scan in controlGitlabPipelineJobVariablesOverride.go.
deny contains finding if {
	some var_name in _protected_variables
	input.pipeline.localGlobalVariables[var_name]
	finding := {
		"code":            "ISSUE-205",
		"severity":        "high",
		"message":         sprintf("The root `variables:` keyword of the CI configuration overrides the controlled variable `%s` with %q.", [var_name, input.pipeline.localGlobalVariables[var_name]]),
		"variableName":    var_name,
		"value":           input.pipeline.localGlobalVariables[var_name],
		"valueProvenance": "ci_file",
		# root_variables, not "global": the root `variables:` keyword of the CI
		# file is what this finding points at, and "global" read on the issues
		# page as a scope rather than a place (2026-09-22 review, ruling R5).
		"location":        "root_variables",
	}
}

_job_overrides contains [job, var_name] if {
	some job in input.pipeline.jobs
	some var_name in _protected_variables
	job.localVariables[var_name]
}

_job_overrides contains [template, var_name] if {
	some template in input.pipeline.hiddenJobs
	some var_name in _protected_variables
	template.localVariables[var_name]
	some job in input.pipeline.jobs
	job.variables[var_name] == template.variables[var_name]
	not job.localVariables[var_name]
}

_protected_variables := vars if {
	vars := input.config.jobVariablesOverride.protectedVariables
	count(vars) > 0
} else := []
