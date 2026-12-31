# METADATA
# title: What the controls and the attack paths of GitHub share
# description: Who a condition stops, and which files a step finds and runs.
package lib.github

# METADATA
# description: The action that a step uses, without its version.
action(uses) := lower(split(uses, "@")[0])

# METADATA
# description: The steps that send the text to the file that uses it, the first one first.
via(source) := object.get(source, "via", [])

# METADATA
# description: The text, with the steps that send it and the conditions it needs, as a finding gives it.
text(source) := {
	"ref": source.ref,
	"via": via(source),
	"conditions": object.get(source, "conditions", []),
}

# METADATA
# description: Where the text is sent from, for a message.
sent_from(steps) := $" sent from {steps[0].file}:{steps[0].line}" if {
	steps != []
} else := ""

# METADATA
# description: No condition is false for a stranger who starts this event.
passes(key, conditions) if every condition in conditions {
	not key in condition.excludes
}
