package gitlab.ci.script.unsafe_variable_expansion_test

import data.gitlab.ci.script.unsafe_variable_expansion as policy

script(text) := {"job": "build", "text": text, "file": ".gitlab-ci.yml", "line": 4}

config := {"dangerous_variables": ["CI_COMMIT_MESSAGE", "CI_COMMIT_REF_NAME"], "allowed_patterns": ["^echo-safe"]}

expands(name, line) := $"Job `build` expands `${name}` in a script line: `{line}`."

cases := {
	"eval": {
		"text": "eval \"$CI_COMMIT_MESSAGE\"",
		"want": {expands("CI_COMMIT_MESSAGE", "eval \"$CI_COMMIT_MESSAGE\"")},
	},
	"sh -c in a block, with braces": {
		"text": "set -e\nbash -c \"echo ${CI_COMMIT_REF_NAME}\"\n",
		"want": {expands("CI_COMMIT_REF_NAME", "set -e\nbash -c \"echo ${CI_COMMIT_REF_NAME}\"")},
	},
	"each dangerous variable of a line": {
		"text": "echo \"$CI_COMMIT_MESSAGE\" && source \"./ci/$CI_COMMIT_REF_NAME.sh\"",
		"want": {
			expands("CI_COMMIT_MESSAGE", "echo \"$CI_COMMIT_MESSAGE\" && source \"./ci/$CI_COMMIT_REF_NAME.sh\""),
			expands("CI_COMMIT_REF_NAME", "echo \"$CI_COMMIT_MESSAGE\" && source \"./ci/$CI_COMMIT_REF_NAME.sh\""),
		},
	},
	"a dot": {
		"text": ". ./env/$CI_COMMIT_REF_NAME",
		"want": {expands("CI_COMMIT_REF_NAME", ". ./env/$CI_COMMIT_REF_NAME")},
	},
	"envsubst piped to a shell": {
		"text": "envsubst < t.sh | sh $CI_COMMIT_MESSAGE",
		"want": {expands("CI_COMMIT_MESSAGE", "envsubst < t.sh | sh $CI_COMMIT_MESSAGE")},
	},
	"xargs sh": {
		"text": "echo $CI_COMMIT_MESSAGE | xargs sh",
		"want": {expands("CI_COMMIT_MESSAGE", "echo $CI_COMMIT_MESSAGE | xargs sh")},
	},
	"no shell re-parses the line": {"text": "echo \"$CI_COMMIT_MESSAGE\"", "want": set()},
	"a longer name": {"text": "eval \"$CI_COMMIT_MESSAGE_OTHER\"", "want": set()},
	"a comment": {"text": "# eval $CI_COMMIT_MESSAGE", "want": set()},
	"a block that starts with a comment": {
		"text": "# run the message\neval \"$CI_COMMIT_MESSAGE\"",
		"want": {expands("CI_COMMIT_MESSAGE", "# run the message\neval \"$CI_COMMIT_MESSAGE\"")},
	},
	"a variable named only in a comment": {"text": "eval \"$SAFE\"\n# $CI_COMMIT_MESSAGE", "want": set()},
	"blank": {"text": "  ", "want": set()},
	"an allowed pattern": {"text": "echo-safe | eval $CI_COMMIT_MESSAGE", "want": set()},
	"an allowed line in a block": {
		"text": "set -e\necho-safe | eval $CI_COMMIT_MESSAGE",
		"want": set(),
	},
	"another line than the allowed one": {
		"text": "echo-safe\neval $CI_COMMIT_MESSAGE",
		"want": {expands("CI_COMMIT_MESSAGE", "echo-safe\neval $CI_COMMIT_MESSAGE")},
	},
}

test_deny[name] if {
	some name, tc in cases
	found := policy.deny with input as {"config": config, "scripts": [script(tc.text)]}
	{f.message | some f in found} == tc.want
}

test_the_line_of_the_variable if {
	block := script("set -e\nbash -c \"echo ${CI_COMMIT_REF_NAME}\"\n")
	found := policy.deny with input as {"config": config, "scripts": [block]}
	{[f.code, f.job, f.file, f.line] | some f in found} == {["GL-CI-SCRIPT-1", "build", ".gitlab-ci.yml", 5]}
}

test_the_line_after_a_comment if {
	block := script("# run the message\n# $CI_COMMIT_MESSAGE\neval \"$CI_COMMIT_MESSAGE\"")
	found := policy.deny with input as {"config": config, "scripts": [block]}
	{f.line | some f in found} == {6}
}

test_the_line_after_an_allowed_one if {
	block := script("echo-safe $CI_COMMIT_MESSAGE\neval $CI_COMMIT_MESSAGE")
	found := policy.deny with input as {"config": config, "scripts": [block]}
	{f.line | some f in found} == {5}
}

test_no_allowed_patterns if {
	no_allowed := object.union(config, {"allowed_patterns": []})
	found := policy.deny with input as {"config": no_allowed, "scripts": [script("echo-safe | eval $CI_COMMIT_MESSAGE")]}
	count(found) == 1
}
