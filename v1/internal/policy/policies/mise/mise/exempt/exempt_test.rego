package mise.mise.exempt_test

import data.mise.mise.exempt

cases := {
	"no pattern": {"patterns": [], "want": false},
	"another path": {"patterns": ["docs/**"], "want": false},
	"a star stays in one folder": {"patterns": ["examples/*"], "want": false},
	"two stars cross folders": {"patterns": ["docs/*", "examples/**"], "want": true},
}

test_path[name] if {
	some name, tc in cases
	found := {true | exempt.path(tc.patterns, "examples/a/mise.toml")}
	found == {true | tc.want}
}
