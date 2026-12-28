package gitlab.ci.jobs.hardcoded_jobs_test

import data.gitlab.ci.jobs.hardcoded_jobs as policy

job(name, file, line, origin) := {
	"name": name, "file": file, "line": line,
	"origin": origin, "include": "", "overrides": [],
}

cases := {
	"jobs of the project's own files": {
		"jobs": [job("build", ".gitlab-ci.yml", 1, "hardcoded"), job("lint", "ci/lint.yml", 3, "hardcoded")],
		"want": {["build", ".gitlab-ci.yml", 1], ["lint", "ci/lint.yml", 3]},
	},
	"a job of a template": {"jobs": [job("sast", "https://h/sast.yml", 2, "template")], "want": set()},
	"a job with no origin": {"jobs": [job("gone", "", 0, "")], "want": set()},
}

test_deny[name] if {
	some name, tc in cases
	found := policy.deny with input as {"jobs": tc.jobs}
	{[f.job, f.file, f.line] | some f in found; f.code == "GL-CI-JOBS-1"} == tc.want
}

test_message if {
	found := policy.deny with input as {"jobs": [job("build", ".gitlab-ci.yml", 1, "hardcoded")]}
	{f.message | some f in found} == {
		"Job `build` is defined in the project CI configuration, not in an included template or component.",
	}
}
