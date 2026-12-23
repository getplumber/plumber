# METADATA
# title: Steps of a workflow
# description: What the messages of the pipeline checks say about where a step is.
package github.pipeline.steps

# METADATA
# title: Subject of a message
# scope: document
# description: |
#   The job a script or a variable belongs to. Without a job it belongs to its
#   scope, an action when it has none.
subject(item) := $"Job `{item.job}`" if {
	item.job != ""
} else := $"The {object.get(item, "scope", "action")}"

# METADATA
# title: Line in a file
# scope: document
# description: |
#   The line of the file for a line of the script. A script that isn't a
#   literal block keeps its first line.
line(script, offset) := script.line + offset if {
	script.literal
} else := script.line
