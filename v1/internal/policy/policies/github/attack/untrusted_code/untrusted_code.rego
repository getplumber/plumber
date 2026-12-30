# METADATA
# title: A stranger's code runs in a job
# description: |
#   The input gives each checkout that a finding says fetches a fork's code,
#   once for each job that runs it, with the steps that come after it. A path
#   needs an event that a stranger starts, a checkout that really fetches
#   their code, a later step that runs it, and something worth reaching.
#   actions/checkout refuses a fork's code in a pull_request_target or
#   workflow_run run when its version has the input allow-unsafe-pr-checkout
#   and the step doesn't set it, so there is no path. A version that wasn't
#   read, or a step that may not run the code, is a doubt.
package github.attack.untrusted_code

import data.lib.attack
import data.lib.attack.github

# METADATA
# title: Paths of a stranger's code
# entrypoint: true
# description: For each job, the path with the fewest barriers.
paths contains {
	"grade": attack.grade(barriers),
	"title": github.title(event.name, targets),
	"steps": array.flatten([
		github.entry(event),
		attack.link(job.link, "the job downloads their code"),
		attack.runs(step),
		barriers,
		[target.step | some target in targets],
	]),
} if {
	some job in input.jobs
	targets := github.targets(job)
	targets != []
	[_, event, step, barriers] := min({[count(stops), started, ran, stops] |
		some started in job.events
		github.starts(job, started)
		_fetches(started, job)
		not _refused(started.name, job.checkout)
		[doubts, _, ran] := _running_step(job, started.name)
		stops := array.flatten([
			github.barriers(job, _needed(started, job)),
			_version(started.name, job),
			_repository(job),
			doubts,
		])
	})
}

_fetches(event, job) if {
	_commit(event, job.link.refs)
	_same_network(job.checkout.repository)
}

_fetches(event, job) if {
	_commit(event, job.link.refs)
	_unclear(job.checkout.repository)
}

_fetches(event, job) if _fork_branch(event.name, job)

_commit(event, refs) if {
	some ref in refs
	regex.match(_commits[event.name], ref)
}

_commit(event, refs) if {
	event.name == "workflow_run"
	"pull_request" in event.upstream
	some ref in refs
	regex.match(`(?i)github\.event\.workflow_run\.(head_sha|head_commit\.id)`, ref)
}

_fork_branch(name, job) if {
	_fork(job.checkout.repository)
	some ref in job.link.refs
	regex.match(_branches[name], ref)
}

_needed(event, job) := object.union(event, {"upstream": ["pull_request"]}) if {
	event.name == "workflow_run"
	"pull_request" in event.upstream
	not _fork_branch(event.name, job)
} else := event

_commits := {
	"pull_request_target": `(?i)github\.event\.(number|pull_request\.(head\.sha|number|merge_commit_sha))`,
	"issue_comment": `(?i)github\.event\.issue\.number`,
}

_branches := {
	"pull_request_target": `(?i)github\.(head_ref|event\.pull_request\.head\.ref)`,
	"workflow_run": `(?i)github\.event\.workflow_run\.head_branch`,
}

_same_network("")

_same_network(repository) if regex.match(_this_repository, repository)

_same_network(repository) if lower(repository) == lower(input.repository)

_same_network(repository) if _fork(repository)

_this_repository := `(?i)\bgithub\.(repository|event\.(repository|pull_request\.base\.repo)\.full_name)\b`

_fork(repository) if regex.match(`(?i)head\.repo\.|head_repository\.`, repository)

_unclear(repository) if {
	contains(repository, "${{")
	not _same_network(repository)
}

_repository(job) := [github.barrier(job.link.file, job.link.line, text)] if {
	_unclear(job.checkout.repository)
	text := "the checkout may read another repository"
} else := []

_guarded_events := {"pull_request_target", "workflow_run"}

_refused(event, checkout) if {
	event in _guarded_events
	checkout.refuses
	not _allowed(checkout.allows)
}

_allowed(allows) if not lower(allows) in {"", "false"}

_version(event, job) := [github.barrier(job.link.file, job.link.line, text)] if {
	event in _guarded_events
	not job.checkout.read
	not _allowed(job.checkout.allows)
	text := "this version of the checkout may refuse a fork's code"
} else := []

_running_step(job, event) := [doubts, i, at] if {
	[_, i, doubts, at] := min({[count(stops), i, stops, {"file": step.file, "line": step.line}] |
		some i, step in job.next
		i < _replaced(job)
		github.passes(event, step.conditions)
		stops := array.concat(github.guards(step.file, step.line, step.conditions), _doubts(step, job.checkout.path))
	})
}

_replaced(job) := min({count(job.next)} | {i |
	some i, step in job.next
	_action(step.uses) == "actions/checkout"
	step.conditions == []
	_folder(object.get(step.inputs, "path", "")) == _folder(job.checkout.path)
	source := [object.get(step.inputs, name, "") | some name in ["ref", "repository"]]
	not contains(concat(" ", source), "${{")
})

_folder(path) := "" if {
	regex.match(`^(\.?/?|\$\{\{\s*github\.workspace\s*\}\}/?)$`, path)
} else := trim_suffix(trim_prefix(path, "./"), "/")

_doubts(step, path) := [] if {
	_folder(path) == ""
	_certain(step)
} else := [github.barrier(step.file, step.line, "nothing proves that this step runs their code")] if {
	not _harmless(step)
}

_certain(step) if startswith(step.uses, "./")

_certain(step) if _action(step.uses) in _runners

_certain(step) if {
	_action(step.uses) == "docker/build-push-action"
	regex.match(`^(\.|[\w-]+(/|$))`, object.get(step.inputs, "context", ""))
}

_certain(step) if {
	_action(step.uses) == "actions/github-script"
	regex.match(_loads_their_file, object.get(step.inputs, "script", ""))
}

_certain(step) if attack.runs_code(step.commands)

_loads_their_file := concat("", [
	`\b(require|import)\s*\(\s*["'`, "`", `](\.{1,2}/|\$\{\{?\s*(github\.workspace|process\.env\.GITHUB_WORKSPACE))`,
])

_action(uses) := lower(split(uses, "@")[0])

_runners := {
	"bahmutov/npm-install",
	"borales/actions-yarn",
	"cypress-io/github-action",
	"goreleaser/goreleaser-action",
	"gradle/gradle-build-action",
	"jdx/mise-action",
	"jfrog/frogbot",
	"pre-commit/action",
	"pypa/cibuildwheel",
}

_harmless(step) if {
	step.uses == ""
	step.parsed
	attack.harmless(step.commands)
}

_harmless(step) if regex.match(_quiet_actions, _action(step.uses))

_harmless(step) if {
	_action(step.uses) == "actions/github-script"
	script := regex.replace(object.get(step.inputs, "script", ""), _own_modules, "")
	not regex.match(`\b(require|import|exec|execSync|spawn|spawnSync|eval)\b`, script)
}

_own_modules := `require\(["'](node:)?(fs|path|os|util|url|crypto)(/promises)?["']\)`

_quiet_actions := concat("", [
	`^(actions/(checkout|cache|setup-[\w-]+|upload-artifact|download-artifact|labeler`,
	`|create-github-app-token)(/.*)?|dependabot/fetch-metadata)$`,
])
