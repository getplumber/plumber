# METADATA
# title: What the controls and the attack paths of GitHub share
# description: Who a condition stops, and which files a step finds and runs.
package lib.github

# METADATA
# description: The action that a step uses, without its version.
action(uses) := lower(split(uses, "@")[0])

# METADATA
# description: No condition is false for a stranger who starts this event.
passes(key, conditions) if every condition in conditions {
	not key in condition.excludes
}
