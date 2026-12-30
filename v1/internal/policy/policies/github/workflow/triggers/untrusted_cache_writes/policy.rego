# METADATA
# title: A run that outsiders can start must not write the cache
# description: |
#   A job must not set cache-mode to write or write-only when an event runs it
#   that GitHub gives read-only access to the cache. The safe events are the
#   ones GitHub lets write the cache of the default branch, and the ones that
#   only write the cache of their own ref. A job whose workflow file matches
#   config.exempt_workflows, or whose <workflow>/<job> name matches
#   config.exempt_jobs, is left out. The input gives the cache-mode that applies
#   to each job, the values it can take, and the events that run the job. An
#   expression that reads a context has none, since GitHub refuses the file.
package github.workflow.triggers.untrusted_cache_writes

_safe := {
	"delete",
	"merge_group",
	"page_build",
	"pull_request",
	"pull_request_review",
	"pull_request_review_comment",
	"push",
	"registry_package",
	"release",
	"repository_dispatch",
	"schedule",
	"workflow_dispatch",
}

# METADATA
# title: Cache open to outsiders
# entrypoint: true
# description: A job can write the cache in a run that an outsider can start (GH-WORKFLOW-TRIGGERS-1).
deny contains {
	"code": "GH-WORKFLOW-TRIGGERS-1",
	"file": job.file,
	"line": job.cache_mode.line,
	"job": job.name,
	"triggers": events,
	"refs": events,
	"message": concat("", [
		$"Job `{job.name}` runs on {listed} with `cache-mode: {job.cache_mode.value}`{_where(job.cache_mode.inherited)}, ",
		"so it can write caches that the runs of the default branch restore.",
	]),
} if {
	some job in input.jobs
	_writes(job.cache_mode.possible)
	events := {event | some event in job.events; not event in _safe}
	events != set()
	not _exempt(job)
	listed := concat(", ", [$"`{event}`" | some event in events])
}

_writes(possible) if {
	every mode in possible {
		mode in {"none", "read", "write", "write-only"}
	}
	some mode in possible
	mode in {"write", "write-only"}
}

_where(true) := " on its workflow"

_where(false) := ""

_exempt(job) if {
	some pattern in input.config.exempt_workflows
	glob.match(pattern, null, job.workflow)
}

_exempt(job) if {
	some pattern in input.config.exempt_jobs
	glob.match(pattern, null, job.qualified)
}
