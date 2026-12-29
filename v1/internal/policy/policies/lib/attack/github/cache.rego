package lib.attack.github

# METADATA
# description: |
#   Where a path can go once a stranger's code runs in the job: to what the
#   job holds, and to what the jobs that restore its cache hold. A restored
#   cache can replace any file of the runner, so each later step can run
#   their code. An approval of the job that restores isn't a barrier: nobody
#   sees the change in what they approve.
endings(job, restorers) := {ending |
	some ending in [_held(job), _cached(job, restorers)]
	ending.goals != []
}

_held(job) := {"goals": found, "barriers": [], "steps": [goal.step | some goal in found]} if found := goals(job)

_cached(job, restorers) := {
	"goals": [goal | some victim in victims; some goal in victim.goals],
	"barriers": victims[0].doubts,
	"steps": array.concat(
		[data.lib.attack.link(job.cache_write, "their code can write the cache of the default branch")],
		[step | some victim in victims; some step in victim.steps],
	),
} if {
	reached := [victim |
		some restorer in restorers
		not _same_run(job, restorer)
		victim := _victim(restorer)
	]
	certain := [victim | some victim in reached; victim.doubts == []]
	victims := [list | some list in [certain, reached]; list != []][0]
} else := {"goals": []}

_same_run(job, restorer) if every field in ["file", "line", "started"] {
	job[field] == restorer[field]
}

_victim(restorer) := {
	"goals": found,
	"doubts": doubts,
	"steps": array.concat([restoring], [goal.step | some goal in found]),
} if {
	not _disabled(restorer.state)
	not restorer.cache_mode in {"none", "write-only"}
	found := goals(restorer)
	found != []
	[_, _, step, doubts] := min({[count(stops), i, used, stops] |
		some i, used in restorer.steps
		used.events != []
		_code_after(used)
		stops := _restore_doubts(used)
	})
	restoring := {
		"kind": "link",
		"file": step.file,
		"line": step.line,
		"text": $"the job `{restorer.name}` restores a cache, so it can run their code",
	}
}

_code_after(step) if step.followed

_code_after(step) if action(step.uses) in _run_tools

_restore_doubts(step) := [] if {
	_restores(step)
} else := [barrier(step.file, step.line, "nothing proves that this step restores a cache")] if {
	_may_restore(step)
}

_restores(step) if {
	cache := _caches[action(step.uses)]
	not _off(step.inputs, cache.off)
	not _depends(step.inputs, object.keys(cache.off))
	_on(step.inputs, cache.on)
}

_restores(step) if {
	startswith(action(step.uses), "docker/b")
	contains(object.get(step.inputs, "cache-from", ""), "type=gha")
}

_may_restore(step) if {
	cache := _caches[action(step.uses)]
	not _off(step.inputs, cache.off)
	_depends(step.inputs, cache.on | object.keys(cache.off))
}

_may_restore(step) if {
	cache := _caches[action(step.uses)]
	not _off(step.inputs, cache.off)
	cache["default"]
	every name in cache.on {
		_not_set(step, name)
	}
	_automatic(step)
}

_on(_, on) if on == set()

_on(inputs, on) if {
	some name in on
	value := _value(inputs, name)
	not value in {"", "false", "auto"}
	not contains(value, "${{")
}

_off(inputs, off) if {
	some name, value in off
	_value(inputs, name) == value
}

_depends(inputs, names) if {
	some name in names
	contains(_value(inputs, name), "${{")
}

_not_set(step, name) if _value(step.inputs, name) == "auto"

_not_set(step, name) if {
	_value(step.inputs, name) == ""
	_by_itself(step)
}

_by_itself(step) if {
	not step.read
	_value(step.inputs, "package-manager-cache") == ""
}

_by_itself(step) if not _value(step.inputs, "package-manager-cache") in {"", "false"}

_automatic(step) if action(step.uses) != "astral-sh/setup-uv"

_automatic(step) if {
	some event in step.events
	not event in {"release", "pull_request_target", "workflow_run"}
}

_value(inputs, name) := lower(object.get(inputs, name, ""))

# METADATA
# description: The action that a step uses, without its version.
action(uses) := lower(split(uses, "@")[0])

_run_tools := {
	"docker/bake-action",
	"docker/build-push-action",
	"docker/setup-qemu-action",
	"golangci/golangci-lint-action",
	"jdx/mise-action",
	"ruby/setup-ruby",
}

_caches := {
	"actions-rust-lang/setup-rust-toolchain": {"on": {"cache"}, "off": {}, "default": true},
	"actions/cache": {"on": set(), "off": {"lookup-only": "true"}},
	"actions/cache/restore": {"on": set(), "off": {"lookup-only": "true"}},
	"actions/setup-dotnet": {"on": {"cache"}, "off": {}},
	"actions/setup-go": {"on": {"cache"}, "off": {}, "default": true},
	"actions/setup-java": {"on": {"cache", "cache-jdk"}, "off": {}},
	"actions/setup-node": {"on": {"cache"}, "off": {}, "default": true},
	"actions/setup-python": {"on": {"cache"}, "off": {}},
	"astral-sh/setup-uv": {"on": {"enable-cache"}, "off": {"restore-cache": "false"}, "default": true},
	"docker/setup-qemu-action": {"on": {"cache-image"}, "off": {}, "default": true},
	"golangci/golangci-lint-action": {"on": set(), "off": {"skip-cache": "true"}},
	"gradle/actions/setup-gradle": {
		"on": set(),
		"off": {"cache-disabled": "true", "cache-write-only": "true", "cache-provider": "external"},
	},
	"gradle/gradle-build-action": {"on": set(), "off": {"cache-disabled": "true", "cache-write-only": "true"}},
	"jdx/mise-action": {"on": {"cache"}, "off": {}, "default": true},
	"mlugg/setup-zig": {"on": {"use-cache"}, "off": {}, "default": true},
	"oven-sh/setup-bun": {"on": set(), "off": {"no-cache": "true"}},
	"pnpm/action-setup": {"on": {"cache"}, "off": {}},
	"ruby/setup-ruby": {"on": {"bundler-cache"}, "off": {}},
	"swatinem/rust-cache": {"on": set(), "off": {"lookup-only": "true"}},
}
