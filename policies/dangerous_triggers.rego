# dangerous-triggers — flag jobs that are genuinely EXPLOITABLE through
# a GitHub Actions trigger that combines attacker-controlled input with
# privileged secrets. The finding fires only when a job runs under such
# a trigger AND checks out fork / PR-controlled code: untrusted code
# then executes with the base repository's secrets and token.
#
# The dangerous events all grant the workflow the base repo's secrets
# while being influenceable by users who are NOT trusted (PR authors,
# issue commenters, fork maintainers, anonymous viewers):
#
#   - pull_request_target / workflow_run — secret-bearing regardless of
#     the source PR or workflow's trust boundary.
#   - issue_comment / pull_request_review / pull_request_review_comment
#     / discussion / discussion_comment — fired by an unprivileged
#     commenter or reviewer, run with secrets on the default branch.
#   - gollum (wiki edit) / fork — triggered by any contributor.
#
# Subscribing to one of these triggers is NOT flagged on its own:
# labelling, milestone, comment and notification workflows legitimately
# need them and are safe as long as they never check out untrusted
# code. The check fires only on the exploitable combination, and
# abstains when a job-level `if:` restricts execution to same-
# repository (non-fork) pull requests.
#
# This is the same exploit class as the March 2025 tj-actions/changed-files
# vector (CVE-2025-30066). The pull_request_target case is owned by
# ISSUE-804 (pull-request-target-with-head-checkout), so it is excluded
# from the event set below to avoid double-firing on the same job.
# ISSUE-802 covers the remaining eight trigger families.
package dangerous_triggers

import rego.v1
import data.lib.actions

import data.lib.location

dangerous_events := {
	# pull_request_target is intentionally omitted — see ISSUE-804.
	"workflow_run",
	"issue_comment",
	"pull_request_review",
	"pull_request_review_comment",
	"discussion_comment",
	"discussion",
	"gollum",
	"fork",
}

# Refs that resolve to fork / PR-controlled content. Checking one of
# these out under a dangerous trigger runs untrusted code with the
# base repository's privileges.
untrusted_ref_patterns := [
	`github\.event\.pull_request\.head\.sha`,
	`github\.event\.pull_request\.head\.ref`,
	`github\.head_ref`,
	`github\.event\.workflow_run\.head_sha`,
	`github\.event\.workflow_run\.head_branch`,
]

# `if:`-condition fragments that neutralise the exploit by restricting
# WHO or WHAT can reach the job. Three families:
#   1. same-repository (non-fork) pull-request guards — fork code never runs.
#   2. workflow_run gated to an upstream PUSH event — the run head is then a
#      trusted base-repo commit, not fork-controlled (#235).
#   3. a trusted author_association ALLOWLIST on the comment / review / issue
#      family (OWNER / MEMBER / COLLABORATOR), via equality or
#      contains(fromJSON(...)). A negated check (`!= 'OWNER'`) is a denylist,
#      not an allowlist, and must NOT match here (#235).
guard_patterns := [
	# 1. same-repo / non-fork pull-request guards
	`head\.repo\.full_name\s*==\s*github\.repository`,
	`github\.repository\s*==\s*[^=]*head\.repo\.full_name`,
	`head\.repo\.fork\s*==\s*false`,
	`head\.repo\.fork\s*!=\s*true`,
	`!\s*github\.event\.pull_request\.head\.repo\.fork`,
	# 2. workflow_run restricted to a trusted upstream push
	`github\.event\.workflow_run\.event\s*==\s*['"]push['"]`,
	# 3. trusted author_association allowlist. The `==` requirement keeps a
	#    `!=` denylist from matching; the contains() form lists trusted roles.
	`author_association\s*==\s*['"](OWNER|MEMBER|COLLABORATOR)['"]`,
	`contains\(.*(OWNER|MEMBER|COLLABORATOR).*author_association`,
]

deny contains finding if {
	some i
	job := input.pipeline.jobs[i]
	_checks_out_untrusted_code(job)
	not _has_guard(job)
	# The risk is a per-job property. Collect every dangerous trigger that
	# reaches this job and emit ONE finding listing them, rather than one
	# duplicate finding per trigger on the same line (#235).
	triggers := sort([t | some t in job.triggers; dangerous_events[t]; not _trusted_trigger(job, t)])
	count(triggers) > 0
	base := {
		"code":     "ISSUE-802",
		"severity": "critical",
		"message":  sprintf("job %q runs under dangerous trigger(s) %s and checks out fork-controlled code — untrusted code executes with the base repo's secrets (CVE-2025-30066 pattern)", [job.name, concat(", ", triggers)]),
		"job":      job.name,
		"subject":  _untrusted_ref_subject(job),
		"line":     _untrusted_checkout_line(job),
	}
	finding := object.union(base, _upstream_blocked_fields(job, triggers))
}

# _upstream_blocked_fields: a workflow_run job whose every upstream can only
# be fed by pull_request_target runs an Actions policy blocks carries
# triggersBlocked and the first upstream's evidence, which the control layer
# reads to downgrade the finding. pull_request and workflow_run upstream
# events are never blocked here: a pull_request upstream still makes the head
# fork-controlled. _trusted_trigger and the triggers list are not touched.
_upstream_blocked_fields(job, triggers) := {"triggersBlocked": true, "blockedEvidence": _upstream_evidence(job)} if {
	triggers == ["workflow_run"]
	upstreams := object.get(job, "workflowRunWorkflows", [])
	count(upstreams) > 0
	every u in upstreams {
		_upstream_blocked(u)
	}
} else := {}

_upstream_blocked(u) if {
	_upstream_in_scan(u)
	not _upstream_open(u)
}

# _upstream_open: some job of upstream u still has an untrusted event that
# is not a blocked pull_request_target. An upstream with no untrusted event
# at all (a push-only one) is not open.
_upstream_open(u) if {
	some other in input.pipeline.jobs
	_names_workflow(other, u)
	some t in object.get(other, "triggers", [])
	t in _untrusted_upstream_events
	not _blocked_prt(other, t)
}

_blocked_prt(other, "pull_request_target") if "pull_request_target" in object.get(other, "blockedTriggers", [])

_upstream_evidence(job) := evs[0] if {
	evs := [object.get(other, "eventPolicyEvidence", "") |
		some u in object.get(job, "workflowRunWorkflows", [])
		some other in input.pipeline.jobs
		_names_workflow(other, u)
		"pull_request_target" in object.get(other, "blockedTriggers", [])
	]
	count(evs) > 0
} else := ""

# _untrusted_checkout_line: the line of the checkout step whose ref is the
# finding's subject (#572), the first one when several check it out.
_untrusted_checkout_line(job) := location.first({object.get(action, "line", 0) |
	some action in job.uses
	_untrusted_ref_subject(job) in _untrusted_refs(action)
})

# _trusted_trigger: a workflow_run trigger whose upstream workflows
# (on.workflow_run.workflows) are all in the scan and none can run on a
# pull request: the triggering run's head is then a commit of the
# repository's own branches, not fork code. An upstream that is itself
# triggered by workflow_run is not trusted (its own head can come from a
# pull request run further up), and neither is an upstream the scan does
# not hold, nor a trigger that names no upstream at all.
_trusted_trigger(job, "workflow_run") if {
	upstreams := object.get(job, "workflowRunWorkflows", [])
	count(upstreams) > 0
	every u in upstreams {
		_upstream_in_scan(u)
		not _upstream_untrusted(u)
	}
}

_untrusted_upstream_events := {"pull_request", "pull_request_target", "workflow_run"}

_upstream_in_scan(u) if {
	some other in input.pipeline.jobs
	_names_workflow(other, u)
}

_upstream_untrusted(u) if {
	some other in input.pipeline.jobs
	_names_workflow(other, u)
	some t in object.get(other, "triggers", [])
	t in _untrusted_upstream_events
}

# _names_workflow: GitHub matches workflow_run's workflows by workflow
# name, and a workflow with no name by its file path.
_names_workflow(job, u) if object.get(job, "workflowName", "") == u

_names_workflow(job, u) if {
	object.get(job, "workflowName", "") == ""
	origin := object.get(job, "originFile", "")
	origin != ""
	_path_names(origin, u)
}

_path_names(origin, u) if origin == u

_path_names(origin, u) if endswith(origin, concat("", ["/", u]))

# _untrusted_ref_subject: the fork-controlled ref the job checks out,
# "${{ }}" removed, the smallest one when several checkouts match.
_untrusted_ref_subject(job) := s if {
	s := min({ref | some action in job.uses; some ref in _untrusted_refs(action)})
} else := ""

# A job checks out untrusted code when an actions/checkout step pins
# its `ref:` to a fork / PR-controlled value.
_checks_out_untrusted_code(job) if {
	some action in job.uses
	count(_untrusted_refs(action)) > 0
}

# _untrusted_refs: the fork-controlled refs an actions/checkout step can
# check out: its `ref:` as written, "${{ }}" removed, else what the step
# output, job output or env variable it reads holds (refSources, #747). An
# output set under a guard is empty when the guard does not hold, so its
# source is left out.
_untrusted_refs(action) := {_unwrapped(ref)} if {
	actions.matches(action.uses, "actions/checkout")
	ref := action.with.ref
	is_string(ref)
	_untrusted_ref(ref)
} else := {source.ref |
	actions.matches(action.uses, "actions/checkout")
	some source in object.get(action, "refSources", [])
	_untrusted_ref(source.ref)
	not _guarded(object.get(source, "conditions", []))
}

_untrusted_ref(ref) if {
	some p in untrusted_ref_patterns
	regex.match(p, ref)
}

_unwrapped(ref) := trim_space(trim_suffix(trim_prefix(ref, "${{"), "}}"))

_has_guard(job) if _guarded(job.conditions)

_guarded(conditions) if {
	some cond in conditions
	some p in guard_patterns
	regex.match(p, cond)
}
