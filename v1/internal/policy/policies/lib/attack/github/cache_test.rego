package lib.attack.github_test

import data.lib.attack.github

write := {
	"code": "GH-WORKFLOW-TRIGGERS-1", "file": "triage.yml", "line": 5,
	"refs": ["issue_comment"],
}

attacked := {
	"file": "triage.yml", "line": 3, "started": "triage.yml",
	"secrets": [], "permissions": [], "cache_write": write,
}

using(uses, inputs) := {"steps": [action(uses, inputs)]}

action(uses, inputs) := {
	"uses": uses, "inputs": inputs, "read": true, "followed": true, "events": ["push"],
	"file": "release.yml", "line": 12,
}

restorer := object.union(using("actions/cache@v4", {}), {
	"name": "publish",
	"file": "release.yml",
	"line": 4,
	"started": "release.yml",
	"state": "",
	"cache_mode": "",
	"secrets": [{"name": "KEY", "file": "release.yml", "line": 20}],
	"permissions": [],
})

unread(uses) := {"steps": [object.union(action(uses, {}), {"read": false})]}

cases := {
	"a cache": {"restorer": {}, "want": {0}},
	"a cache looked up only": {"restorer": using("actions/cache@v4", {"lookup-only": "true"}), "want": set()},
	"a cache looked up when a condition says so": {
		"restorer": using("actions/cache@v4", {"lookup-only": "${{ inputs.x }}"}),
		"want": {1},
	},
	"a cache with nothing after it": {
		"restorer": {"steps": [object.union(action("actions/cache@v4", {}), {"followed": false})]},
		"want": set(),
	},
	"a cache of Rust": {"restorer": using("Swatinem/rust-cache@v2", {}), "want": {0}},
	"Go, by default": {"restorer": using("actions/setup-go@v5", {"cache": "true"}), "want": {0}},
	"Go, turned off": {"restorer": using("actions/setup-go@v5", {"cache": "false"}), "want": set()},
	"Go, not read": {"restorer": unread("actions/setup-go@v5"), "want": {1}},
	"Go, when a condition says so": {
		"restorer": using("actions/setup-go@v5", {"cache": "${{ inputs.x }}"}),
		"want": {1},
	},
	"Node, with a cache": {"restorer": using("actions/setup-node@v4", {"cache": "npm"}), "want": {0}},
	"Node, without": {"restorer": using("actions/setup-node@v4", {}), "want": set()},
	"Node, that finds the package manager": {
		"restorer": using("actions/setup-node@v6", {"package-manager-cache": "true"}),
		"want": {1},
	},
	"Gradle": {"restorer": using("gradle/actions/setup-gradle@v4", {}), "want": {0}},
	"Gradle, turned off": {
		"restorer": using("gradle/actions/setup-gradle@v4", {"cache-disabled": "true"}),
		"want": set(),
	},
	"an action without a cache": {"restorer": using("actions/checkout@v4", {}), "want": set()},
	"a disabled workflow": {"restorer": {"state": "disabled_manually"}, "want": set()},
	"a job that doesn't read the cache": {"restorer": {"cache_mode": "write-only"}, "want": set()},
	"a job with nothing to reach": {"restorer": {"secrets": []}, "want": set()},
	"the same job": {"restorer": {"file": "triage.yml", "line": 3, "started": "triage.yml"}, "want": set()},
	"the same called job, for a release": {"restorer": {"file": "triage.yml", "line": 3}, "want": {0}},
	"a step that never runs": {
		"restorer": {"steps": [object.union(action("actions/cache@v4", {}), {"events": []})]},
		"want": set(),
	},
	"a last step that runs its own tools": {
		"restorer": {"steps": [object.union(action("golangci/golangci-lint-action@v9", {}), {"followed": false})]},
		"want": {0},
	},
	"Rust, looked up only": {"restorer": using("Swatinem/rust-cache@v2", {"lookup-only": "true"}), "want": set()},
	"Java, one input that depends": {
		"restorer": using("actions/setup-java@v5", {"cache": "maven", "cache-jdk": "${{ inputs.x }}"}),
		"want": {0},
	},
	"Gradle, another cache": {
		"restorer": using("gradle/actions/setup-gradle@v5", {"cache-provider": "external"}),
		"want": set(),
	},
	"Java, only the JDK": {"restorer": using("actions/setup-java@v5", {"cache-jdk": "true"}), "want": {0}},
	"Bun": {"restorer": using("oven-sh/setup-bun@v2", {"no-cache": "false"}), "want": {0}},
	"the layers of an image": {
		"restorer": using("docker/build-push-action@v6", {"cache-from": "type=gha"}),
		"want": {0},
	},
	"an image without a cache": {"restorer": using("docker/build-push-action@v6", {}), "want": set()},
	"uv, on": {"restorer": using("astral-sh/setup-uv@v7", {"enable-cache": "true"}), "want": {0}},
	"uv, that doesn't restore": {
		"restorer": using("astral-sh/setup-uv@v7", {"enable-cache": "true", "restore-cache": "false"}),
		"want": set(),
	},
	"uv, by default": {"restorer": using("astral-sh/setup-uv@v7", {"enable-cache": "auto"}), "want": {1}},
	"uv, by default, in a release": {
		"restorer": {"steps": [object.union(
			action("astral-sh/setup-uv@v7", {"enable-cache": "auto"}),
			{"events": ["release"]},
		)]},
		"want": set(),
	},
	"Node, not read": {"restorer": unread("actions/setup-node@v5"), "want": {1}},
	"Node, not read, turned off": {
		"restorer": {"steps": [object.union(
			action("actions/setup-node@v5", {"package-manager-cache": "false"}),
			{"read": false},
		)]},
		"want": set(),
	},
}

test_doubts[name] if {
	some name, tc in cases
	found := github.endings(attacked, [object.union(restorer, tc.restorer)])
	{count(e.barriers) | some e in found} == tc.want
}

test_no_cache if github.endings(object.remove(attacked, ["cache_write"]), [restorer]) == set()

test_two_endings if {
	job := object.union(attacked, {"secrets": [{"name": "OWN", "file": "triage.yml", "line": 8}]})
	{[g.name | some g in e.goals] | some e in github.endings(job, [restorer])} == {["OWN"], ["KEY"]}
}

test_certain_jobs_only if {
	doubtful := object.union_n([restorer, unread("jdx/mise-action@v3"), {"line": 40}])
	[e] := [e | some e in github.endings(attacked, [doubtful, restorer])]
	e.barriers == []
	[step.text | some step in e.steps] == [
		"their code can write the cache of the default branch",
		"the job `publish` restores a cache, so it can run their code",
		"the job holds `KEY`",
	]
}
