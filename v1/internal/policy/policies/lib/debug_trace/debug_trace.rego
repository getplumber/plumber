# METADATA
# title: Debug variables
# description: What both forges decide about the variables that turn on debug logging.
package lib.debug_trace

# METADATA
# title: Turned on
# description: True when the value turns the variable on, spaces and case aside.
on(value) if lower(trim_space(value)) in {"true", "1", "yes"}
