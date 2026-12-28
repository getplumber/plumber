package github.workflow.secrets.exported_context_test

import data.github.workflow.secrets.exported_context as policy

cases := {
	"every secret": {"text": "${{ toJSON(secrets) }}", "codes": {"GH-WORKFLOW-SECRETS-3"}},
	"another case, with spaces": {"text": "${{ tojson( Secrets ) }}", "codes": {"GH-WORKFLOW-SECRETS-3"}},
	"inside another call": {"text": "${{ contains(toJSON(secrets), 'x') }}", "codes": {"GH-WORKFLOW-SECRETS-3"}},
	"one secret": {"text": "${{ toJSON(secrets.NPM_TOKEN) }}", "codes": set()},
	"another context": {"text": "${{ toJSON(github) }}", "codes": set()},
}

test_deny[name] if {
	some name, tc in cases
	found := policy.deny with input as {"expressions": [expression(7, tc.text)]}
	{f.code | some f in found} == tc.codes
}

test_one_finding_per_line if {
	found := policy.deny with input as {"expressions": [
		expression(7, "${{ toJSON(secrets) }}"),
		expression(7, "${{ format('{0}', toJSON(secrets)) }}"),
		expression(8, "${{ toJSON(secrets) }}"),
	]}
	{f.line | some f in found} == {7, 8}
	count(found) == 2
}

test_finding if {
	found := policy.deny with input as {"expressions": [expression(7, "${{ toJSON(secrets) }}")]}
	found == {{
		"code": "GH-WORKFLOW-SECRETS-3",
		"file": "ci.yml",
		"line": 7,
		"job": "deploy",
		"message": concat("", [
			"`${{ toJSON(secrets) }}` puts every secret that the job can read in one text, ",
			"so a single log or action can leak them all. Pass the ones it needs by name.",
		]),
	}}
}

expression(line, text) := {"file": "ci.yml", "line": line, "job": "deploy", "text": text}
