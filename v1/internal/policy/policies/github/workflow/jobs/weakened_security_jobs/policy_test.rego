package github.workflow.jobs.weakened_security_jobs_test

import data.github.workflow.jobs.weakened_security_jobs as policy

cases := {
	"by its id": {"id": "trivy-scan", "workflow": "ci", "want": {"GH-WORKFLOW-JOBS-1"}},
	"by its file": {"id": "analyze", "workflow": "codeql", "want": {"GH-WORKFLOW-JOBS-1"}},
	"by its whole id": {"id": "sast", "workflow": "ci", "want": {"GH-WORKFLOW-JOBS-1"}},
	"another job": {"id": "lint", "workflow": "ci", "want": set()},
	"an expression": {"id": "trivy-scan", "value": "${{ matrix.experimental }}", "want": set()},
	"off": {"id": "trivy-scan", "value": "false", "want": set()},
	"not asked for": {"id": "trivy-scan", "must": false, "want": set()},
}

test_deny[name] if {
	some name, tc in cases
	found := policy.deny with input as input_of(tc)
	{f.code | some f in found} == tc.want
}

test_finding if {
	found := policy.deny with input as input_of({"id": "trivy-scan"})
	found == {{
		"code": "GH-WORKFLOW-JOBS-1", "file": "ci.yml", "line": 5, "job": "trivy-scan",
		"message": "Security job `trivy-scan` is weakened by `continue-on-error: true`, which hides a failed scan.",
	}}
}

input_of(tc) := {
	"config": {
		"security_job_patterns": ["*codeql*", "*-scan", "sast"],
		"allow_failure_must_be_false": object.get(tc, "must", true),
	},
	"jobs": [{
		"file": "ci.yml", "line": 5, "id": tc.id, "workflow": object.get(tc, "workflow", "ci"),
		"continue_on_error": object.get(tc, "value", "True"),
	}],
}
