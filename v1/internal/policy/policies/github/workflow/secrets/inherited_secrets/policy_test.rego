package github.workflow.secrets.inherited_secrets_test

import data.github.workflow.secrets.inherited_secrets as policy

cases := {
	"every secret": {"secrets": "inherit", "codes": {"ISSUE-302"}},
	"secrets by name": {"secrets": "", "codes": set()},
}

test_deny[name] if {
	some name, tc in cases
	found := policy.deny with input as {"calls": [call(tc.secrets)]}
	{f.code | some f in found} == tc.codes
}

test_finding if {
	found := policy.deny with input as {"calls": [call("inherit")]}
	found == {{
		"code": "ISSUE-302",
		"file": "ci.yml",
		"line": 5,
		"job": "publish",
		"message": concat("", [
			"Job `publish` passes every secret it can read to `acme/ci/.github/workflows/w.yml@v1` with `secrets: inherit`. ",
			"Name the ones that workflow needs.",
		]),
	}}
}

call(secrets) := {
	"file": "ci.yml",
	"line": 5,
	"job": "publish",
	"uses": "acme/ci/.github/workflows/w.yml@v1",
	"secrets": secrets,
}
