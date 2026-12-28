# METADATA
# title: Security policy source
# description: |
#   The project must link the expected security policy project: the one with
#   expected_project_id, else the one at expected_project_path, else any. A
#   link inherited from a group isn't seen.
package gitlab.project.security_policy.source

_expected_id := object.get(input.config, "expected_project_id", 0)

_expected_path := object.get(input.config, "expected_project_path", "")

_normalized(path) := trim(lower(path), "/")

default _expected := ""

_expected := $" (expected id `{_expected_id}`)" if _expected_id != 0

_expected := $" (expected path `{_expected_path}`)" if {
	_expected_id == 0
	_expected_path != ""
}

_linked := $"id `{input.project.id}`, path `{input.project.path}`"

_matches if input.project.id == _expected_id

_matches if {
	_expected_id == 0
	_normalized(input.project.path) == _normalized(_expected_path)
}

# METADATA
# title: No security policy project
# entrypoint: true
# description: No security policy project is linked to the project (GL-PROJECT-SECURITY-POLICY-1).
deny contains {
	"code": "GL-PROJECT-SECURITY-POLICY-1",
	"file": "",
	"line": 0,
	"message": $"No GitLab security policy project is linked to this project{_expected}, or the token can't read it.",
} if {
	input.project.id == 0
}

# METADATA
# title: Unexpected security policy project
# description: The linked security policy project isn't the expected one (GL-PROJECT-SECURITY-POLICY-1).
deny contains {
	"code": "GL-PROJECT-SECURITY-POLICY-1",
	"file": "",
	"line": 0,
	"message": $"The linked GitLab security policy project ({_linked}) is not the expected one{_expected}.",
} if {
	input.project.id != 0
	_expected != ""
	not _matches
}
