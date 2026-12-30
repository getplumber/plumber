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
