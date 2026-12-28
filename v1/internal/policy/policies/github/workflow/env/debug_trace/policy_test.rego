package github.workflow.env.debug_trace_test

import data.github.workflow.env.debug_trace as policy

config := {"forbidden_variables": ["ACTIONS_STEP_DEBUG", "ACTIONS_RUNNER_DEBUG"]}

values := {
	"true": {"value": "true", "want": {"Job `build` sets the debug variable `actions_step_debug` to \"true\"."}},
	"yes, with spaces": {
		"value": " Yes ",
		"want": {"Job `build` sets the debug variable `actions_step_debug` to \" Yes \"."},
	},
	"an expression": {"value": "${{ vars.DEBUG }}", "want": {concat("", [
		"Job `build` sets the debug variable `actions_step_debug` to the expression ",
		"\"${{ vars.DEBUG }}\", so it may be on.",
	])}},
	"false": {"value": "false", "want": set()},
	"empty": {"value": "", "want": set()},
}

test_value[name] if {
	some name, tc in values
	found := policy.deny with input as {"config": config, "variables": [variable({"value": tc.value})], "scripts": []}
	{f.message | some f in found} == tc.want
}

test_other_variable if {
	other := variable({"name": "DEBUG", "key": "DEBUG"})
	found := policy.deny with input as {"config": config, "variables": [other], "scripts": []}
	found == set()
}

test_workflow_env if {
	v := variable({"scope": "workflow", "job": ""})
	found := policy.deny with input as {"config": config, "variables": [v], "scripts": []}
	{[f.code, f.file, f.line, f.job, f.message] | some f in found} == {[
		"GH-WORKFLOW-ENV-1", "ci.yml", 3, "",
		"The workflow sets the debug variable `actions_step_debug` to \"true\".",
	]}
}

scripts := {
	"a redirection": {"text": "echo\necho ACTIONS_STEP_DEBUG=true >> $GITHUB_ENV", "want": {8}},
	"a quoted file": {"text": "echo ACTIONS_STEP_DEBUG=true >> \"$GITHUB_ENV\"", "want": {7}},
	"braces": {"text": "echo actions_step_debug=true > ${GITHUB_ENV}", "want": {7}},
	"tee": {"text": "echo ACTIONS_STEP_DEBUG=true | tee -a \"$GITHUB_ENV\"", "want": {7}},
	"the github context": {"text": "echo ACTIONS_STEP_DEBUG=true >> ${{ github.env }}", "want": {7}},
	"PowerShell": {"text": "echo ACTIONS_STEP_DEBUG=true >> $env:GITHUB_ENV", "want": {7}},
	"a PowerShell command": {
		"text": "'ACTIONS_STEP_DEBUG=true' | Out-File -Append -FilePath $env:GITHUB_ENV",
		"want": {7},
	},
	"a heredoc": {
		"text": "cat <<EOF >> $GITHUB_ENV\nA=b\nACTIONS_STEP_DEBUG=true\nACTIONS_STEP_DEBUG=1\nEOF",
		"want": {9},
	},
	"two writes": {
		"text": "echo ACTIONS_STEP_DEBUG=true >> $GITHUB_ENV\necho ACTIONS_STEP_DEBUG=1 >> $GITHUB_ENV",
		"want": {7, 8},
	},
	"the value of a variable": {"text": "echo \"ACTIONS_STEP_DEBUG=$VALUE\" >> $GITHUB_ENV", "want": {7}},
	"the value of printf": {"text": "printf 'ACTIONS_STEP_DEBUG=%s\\n' 1 >> $GITHUB_ENV", "want": {7}},
	"the name given to printf": {"text": "printf '%s=%s' ACTIONS_STEP_DEBUG true >> $GITHUB_ENV", "want": {7}},
	"a value on several lines": {"text": "echo 'ACTIONS_STEP_DEBUG<<EOF' >> $GITHUB_ENV", "want": {7}},
	"a group": {"text": "{\n  echo ACTIONS_STEP_DEBUG=true\n} >> $GITHUB_ENV", "want": {8}},
	"turned off": {"text": "echo ACTIONS_STEP_DEBUG=false >> $GITHUB_ENV", "want": set()},
	"turned off, and on for one command": {
		"text": "echo ACTIONS_STEP_DEBUG=0 >> $GITHUB_ENV\nACTIONS_STEP_DEBUG=true ./run.sh",
		"want": set(),
	},
	"turned off in a heredoc": {"text": "cat <<EOF >> $GITHUB_ENV\nACTIONS_STEP_DEBUG=false\nEOF", "want": set()},
	"only read": {"text": "if [ \"$ACTIONS_STEP_DEBUG\" = true ]; then a; fi\necho A=b >> $GITHUB_ENV", "want": set()},
	"copied to another variable": {"text": "echo A=${ACTIONS_STEP_DEBUG} >> $GITHUB_ENV", "want": set()},
	"another variable": {"text": "echo MY_ACTIONS_STEP_DEBUG=true >> $GITHUB_ENV", "want": set()},
	"another file": {"text": "echo ACTIONS_STEP_DEBUG=true >> $GITHUB_OUTPUT", "want": set()},
}

test_script[name] if {
	some name, tc in scripts
	found := policy.deny with input as {"config": config, "variables": [], "scripts": [script(tc.text)]}
	{f.line | some f in found} == tc.want
}

test_script_message if {
	text := "echo ACTIONS_RUNNER_DEBUG=true >> $GITHUB_ENV"
	found := policy.deny with input as {"config": config, "variables": [], "scripts": [script(text)]}
	{[f.code, f.file, f.job, f.message] | some f in found} == {[
		"GH-WORKFLOW-ENV-1", "ci.yml", "build",
		"Job `build` writes the debug variable `ACTIONS_RUNNER_DEBUG` to `$GITHUB_ENV`.",
	]}
}

variable(fields) := object.union(
	{
		"file": "ci.yml", "line": 3, "job": "build",
		"name": "actions_step_debug", "key": "ACTIONS_STEP_DEBUG", "value": "true",
	},
	fields,
)

script(text) := {"file": "ci.yml", "line": 7, "job": "build", "text": text, "literal": true}
