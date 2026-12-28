package mise.mise.request_test

import data.mise.mise.request

cases := {
	"a version": {"tool": {"request": "24", "unquoted": false}, "want": set()},
	"a number": {
		"tool": {"request": "24", "unquoted": true},
		"want": {"the version isn't a quoted string, which mise rejects"},
	},
	"a template": {
		"tool": {"request": "{{ env.NODE }}", "unquoted": false},
		"want": {"the version is a template, which only mise can resolve"},
	},
	"nothing": {"tool": {"request": " ", "unquoted": false}, "want": {"it has no version"}},
}

test_unreadable[name] if {
	some name, tc in cases
	found := {reason | reason := request.unreadable(tc.tool)}
	found == tc.want
}
