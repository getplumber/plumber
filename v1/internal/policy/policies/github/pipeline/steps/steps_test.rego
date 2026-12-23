package github.pipeline.steps_test

import data.github.pipeline.steps

subjects := {
	"Job `build`": {"job": "build"},
	"The action": {"job": ""},
	"The workflow": {"scope": "workflow", "job": ""},
}

test_subject[text] if {
	some text, item in subjects
	steps.subject(item) == text
}

test_line_of_a_literal_block if steps.line({"line": 4, "literal": true}, 2) == 6

test_line_of_another_script if steps.line({"line": 4, "literal": false}, 2) == 4
