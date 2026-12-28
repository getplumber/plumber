# METADATA
# title: References of a workflow
# description: What the checks about actions share on the uses keys of steps and jobs.
package github.workflow.uses.references

# METADATA
# title: Reference to another repository
# scope: document
# description: |
#   A path of the repository and a Docker image are no action of another
#   repository. Neither is the analyzed repository itself, when its name is
#   known.
external(ref, repository) if {
	not ref.local
	not _own(ref.repository, repository)
}

_own(name, repository) if {
	name != ""
	name == repository
}

# METADATA
# title: GitHub's own actions
# scope: document
# description: GitHub publishes the actions of these two owners.
official(owner) if owner in {"actions", "github"}

# METADATA
# title: Subject of a message
# scope: document
# description: The job or the action that holds the reference, and what it names.
subject(ref) := $"Job `{ref.job}` calls the reusable workflow `{ref.uses}`" if {
	ref.workflow
} else := $"Job `{ref.job}` uses the action `{ref.uses}`" if {
	ref.job != ""
} else := $"The action uses the action `{ref.uses}`"
