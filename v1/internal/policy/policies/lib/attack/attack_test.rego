package lib.attack_test

import data.lib.attack

test_grade if {
	attack.grade([]) == "E"
	attack.grade([{"kind": "barrier"}]) == "D"
}

lists := {
	"one": {"names": ["A"], "want": "A"},
	"two": {"names": ["A", "B"], "want": "A and B"},
	"four": {"names": ["A", "B", "C", "D"], "want": "A, B, C and D"},
	"six": {"names": ["A", "B", "C", "D", "E", "F"], "want": "A, B, C and 3 other secrets"},
}

test_listed[name] if {
	some name, tc in lists
	attack.listed(tc.names) == tc.want
}

pinned_cases := {
	"raw.githubusercontent.com/acme/x/%s/i.sh": true,
	"https://github.com/acme/x/raw/%s/i.sh": true,
	"https://github.com/acme/x/archive/%s.tar.gz": true,
	"https://gitlab.com/acme/x/-/raw/%s/i.sh": true,
	"https://example.com/dl/%s/i.sh": false,
}

test_pinned_url[address] if {
	some address, want in pinned_cases
	{true | attack.pinned_url(sprintf(address, ["0123456789012345678901234567890123456789"]))} == {true | want}
}
