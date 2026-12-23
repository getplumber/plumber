package lib.debug_trace_test

import data.lib.debug_trace

test_on[value] if {
	some value in ["true", "TRUE", " yes\n", "1"]
	debug_trace.on(value)
}

test_off[value] if {
	some value in ["", "false", "0", "$DEBUG"]
	not debug_trace.on(value)
}
