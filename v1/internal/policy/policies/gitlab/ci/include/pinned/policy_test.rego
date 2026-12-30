package gitlab.ci.include.pinned_test

import data.gitlab.ci.include.pinned as policy

commit := "0123456789012345678901234567890123456789"

component := {
	"kind": "component", "source": "gitlab.com/Acme/scan/job", "address": "gitlab.com/acme/scan/job",
	"ref": "1.0.0", "version": "1.0.0", "integrity": "", "dot_segment": false, "file": ".gitlab-ci.yml", "line": 3,
}

remote := object.union(component, {
	"kind": "remote", "source": "https://ci.example.com/Release.yml", "address": "ci.example.com/release.yml",
	"ref": "", "version": "",
})

at(address) := {"address": address}

settings := {
	"trusted_sources": ["gitlab.com/components/*"], "trust_same_group": true,
	"forbidden_versions": ["main", "~latest"],
}

given(include, config) := {
	"includes": [include], "host": "gitlab.com", "project": "me/app", "group": "me",
	"config": object.union(settings, config),
}

cases := {
	"a component by a tag": {"include": component, "want": {"GL-CI-INCLUDE-10"}},
	"a component by a commit": {
		"include": object.union(component, {"ref": commit, "version": commit}),
		"want": set(),
	},
	"a component by a short commit": {
		"include": object.union(component, {"ref": "0123456", "version": "0123456"}),
		"want": {"GL-CI-INCLUDE-10"},
	},
	"a component by a forbidden version": {
		"include": object.union(component, {"ref": "~latest", "version": "~latest"}),
		"want": set(),
	},
	"a component by a variable": {
		"include": object.union(component, {"ref": "$VERSION", "version": "$VERSION"}),
		"want": set(),
	},
	"a component of GitLab": {
		"include": object.union(component, at("gitlab.com/components/sast/sast")),
		"want": set(),
	},
	"a component of the same group": {
		"include": object.union(component, at("gitlab.com/me/scan/job")),
		"want": set(),
	},
	"a component of the same group, not trusted": {
		"include": object.union(component, at("gitlab.com/me/scan/job")),
		"config": {"trust_same_group": false},
		"want": {"GL-CI-INCLUDE-10"},
	},
	"a component of the project itself": {
		"include": object.union(component, at("gitlab.com/me/app/job")),
		"config": {"trust_same_group": false},
		"want": set(),
	},
	"a file of the project itself": {
		"include": object.union(component, {"kind": "project", "address": "gitlab.com/me/app"}),
		"config": {"trust_same_group": false},
		"want": set(),
	},
	"a tag that ends like a commit": {
		"include": object.union(component, {"kind": "project", "ref": $"scan@{commit}", "version": commit}),
		"want": {"GL-CI-INCLUDE-10"},
	},
	"a remote file that leaves its commit": {
		"include": object.union(remote, {
			"source": $"https://gitlab.com/acme/ci/-/raw/{commit}/../main/a.yml",
			"dot_segment": true,
		}),
		"want": {"GL-CI-INCLUDE-9"},
	},
	"a component that leaves the group": {
		"include": object.union(component, {"address": "gitlab.com/me/../acme/job", "dot_segment": true}),
		"want": {"GL-CI-INCLUDE-10"},
	},
	"a remote file": {"include": remote, "want": {"GL-CI-INCLUDE-9"}},
	"a remote file with its hash": {"include": object.union(remote, {"integrity": "sha256-x"}), "want": set()},
	"a remote file of a commit": {
		"include": object.union(remote, {"source": $"https://gitlab.com/acme/ci/-/raw/{commit}/a.yml"}),
		"want": set(),
	},
	"a remote file of the same group": {
		"include": object.union(remote, at("gitlab.com/me/ci/-/raw/main/a.yml")),
		"want": set(),
	},
}

test_deny[name] if {
	some name, tc in cases
	found := policy.deny with input as given(tc.include, object.get(tc, "config", {}))
	{f.code | some f in found} == tc.want
}

test_the_project_is_not_known if {
	unknown := object.union(given(component, {}), {"host": "", "project": "", "group": ""})
	found := policy.deny with input as unknown
	count(found) == 1
}

unversioned := object.union(component, {"kind": "project", "source": "/b.yml", "ref": "", "version": ""})

findings := {
	"a remote file": {"include": remote, "want": {
		"code": "GL-CI-INCLUDE-9", "file": ".gitlab-ci.yml", "line": 3, "refs": ["https://ci.example.com/Release.yml"],
		"message": concat("", [
			"The remote include `https://ci.example.com/Release.yml` has no `integrity`, ",
			"so whoever controls it can change it.",
		]),
	}},
	"a tag": {"include": component, "want": {
		"code": "GL-CI-INCLUDE-10", "file": ".gitlab-ci.yml", "line": 3, "refs": ["gitlab.com/acme/scan/job"],
		"message": concat("", [
			"The include `gitlab.com/Acme/scan/job` uses `1.0.0`, which its owner can move. ",
			"Pin it to a full commit SHA.",
		]),
	}},
	"no version": {"include": unversioned, "want": {
		"code": "GL-CI-INCLUDE-10", "file": ".gitlab-ci.yml", "line": 3, "refs": ["gitlab.com/acme/scan/job"],
		"message": concat("", [
			"The include `/b.yml` of `gitlab.com/acme/scan/job` names no version, so it follows the default branch. ",
			"Pin it to a full commit SHA.",
		]),
	}},
}

test_finding[name] if {
	some name, tc in findings
	found := policy.deny with input as given(tc.include, {})
	found == {tc.want}
}
