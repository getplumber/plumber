# METADATA
# title: A stranger's code in a cache
# description: |
#   A merge request can change the cache of a job on a protected branch when
#   both use the same cache. The input gives every job with its script, its
#   rules and its caches. A cache that findings say is shared has the links
#   of these findings. A path needs a job that a merge request starts, which
#   runs their code and saves a cache, and a job outside merge requests that
#   restores this cache, runs its files and holds a secret, even a protected
#   one.
package gitlab.attack.cached_code

import data.lib.attack
import data.lib.attack.gitlab

# METADATA
# title: Path of a stranger's code through a cache
# entrypoint: true
# description: The pair of jobs that reaches the most secrets, among those with the fewest doubts.
paths contains {
	"grade": attack.grade([gitlab.barrier]),
	"title": $"Anyone who opens a merge request can use {attack.listed(found.secrets)}",
	"also": {link | some [_, _, _, _, pair] in _pairs; some link in pair.restored.links},
	"steps": array.flatten([
		gitlab.entry(found.writer, found.starts),
		attack.runs(found.brings),
		_at(found.saved, $"the job `{found.writer}` saves the cache `{found.saved.name}`"),
		attack.link(found.restored.links[0], $"the job `{found.reader}` restores it outside merge requests"),
		_at(found.runs, $"the job `{found.reader}` can run their files from the cache"),
		gitlab.barrier,
		found.doubts,
		[gitlab.goal(name) | some name in found.secrets],
	]),
} if {
	gitlab.pipeline_starts(input.workflow)
	gitlab.pipeline_outside(input.workflow)
	[_, _, _, _, found] := min(_pairs)
}

_pairs contains [count(doubts), 0 - count(reader.secrets), i, k, pair] if {
	some [i, writer] in _writers
	some [k, reader] in _readers
	_same(writer, reader)
	doubts := array.concat(writer.unsure, [doubt | some doubt in reader.unclear; not doubt in writer.unsure])
	pair := object.union_n([writer, reader, {"doubts": doubts}])
}

_writers contains [i, {"writer": job.name, "starts": at, "saved": saved, "brings": brings, "unsure": unsure}] if {
	some i, job in input.jobs
	at := gitlab.starts(job, input.workflow)
	[brings, unsure] := gitlab.running(job.scripts)
	some saved in job.caches
	saved.policy != "pull"
	saved.name != ""
	not regex.match(_changes, saved.name)
}

_readers contains [k, {
	"reader": job.name, "restored": restored, "runs": runs,
	"unclear": unclear, "secrets": secrets,
}] if {
	some k, job in input.jobs
	some restored in job.caches
	restored.links != []
	restored.policy != "push"
	gitlab.outside(job)
	[runs, unclear] := gitlab.running(job.scripts)
	secrets := sort({v.name | some v in input.variables; gitlab.held(v, job.environment)})
	secrets != []
}

_same(writer, reader) if {
	_named(writer.saved.name, reader.restored)
	not contains(writer.saved.name, "CI_JOB_")
}

_same(writer, reader) if {
	_named(writer.saved.name, reader.restored)
	writer.writer == reader.reader
}

_named(name, restored) if {
	some other in array.concat([restored.name], restored.fallback_keys)
	_covers(name, other)
}

_covers(name, other) if name == other

_covers(name, other) if {
	not regex.match(_changes, other)
	[before, after] := regex.split(`\$CI_COMMIT_REF_(NAME|SLUG)`, name)
	startswith(other, before)
	endswith(other, after)
}

_changes := $"CI_({concat("|", _changing)})"

_changing := {
	`JOB_(ID|URL|STARTED_AT|TOKEN)`,
	`PIPELINE_`,
	`MERGE_REQUEST_`,
	`COMMIT_(SHA|SHORT_SHA|BEFORE_SHA|BRANCH|TAG|REF_PROTECTED|TIMESTAMP|TITLE|MESSAGE)`,
	`ENVIRONMENT_`,
}

_at(place, text) := {"kind": "link", "file": place.file, "line": place.line, "text": text}
