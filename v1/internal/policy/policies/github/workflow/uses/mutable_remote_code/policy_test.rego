package github.workflow.uses.mutable_remote_code_test

import data.github.workflow.uses.mutable_remote_code as policy

piped(command) := piping(command, "")

piping(command, script) := {
	"how": "piped", "text": command, "command": command, "script": script, "around": command, "refs": [],
	"file": "u", "line": 3,
}

fetched(how, ref, around) := {
	"how": how, "text": "raw.example/x.sh", "command": "", "around": around, "refs": [ref],
	"file": "u", "line": 3,
}

decoded := {"how": "decoded", "text": "base64 -d | sh", "command": "", "around": "", "refs": [], "file": "u", "line": 9}

image(tag, digest) := {"uses": "docker://acme/a", "tag": tag, "digest": digest, "file": "u", "line": 2}

cases := {
	"nothing": {"source": {}, "codes": set()},
	"a pipe": {"source": {"commands": [piped("curl https://x.example/i | sh")]}, "codes": {"GH-WORKFLOW-USES-8"}},
	"a pipe of a commit": {
		"source": {"commands": [piped("curl https://x.example/b4ffde65f46336ab88eb53be808477a3936bae11/i | sh")]},
		"codes": set(),
	},
	"a pipe of a version": {"source": {"commands": [piped("curl https://x.example/v1.2.3/i | sh")]}, "codes": set()},
	"a pipe into a local script": {
		"source": {"commands": [piping("curl https://x.example/i | python3 -u gen.py", "gen.py")]},
		"codes": set(),
	},
	"a pipe into a remote script": {
		"source": {"commands": [piping("curl https://x.example/i | node https://x.example/i.js", "https://x.example/i.js")]},
		"codes": {"GH-WORKFLOW-USES-8"},
	},
	"a script of a branch": {"source": {"commands": [fetched("script", "main", "")]}, "codes": {"GH-WORKFLOW-USES-8"}},
	"a script of a tag": {"source": {"commands": [fetched("script", "v1", "")]}, "codes": set()},
	"a saved file of a branch": {"source": {"commands": [fetched("saved", "HEAD", "")]}, "codes": {"GH-WORKFLOW-USES-8"}},
	"a checksum next to it": {
		"source": {"commands": [fetched("saved", "main", "sha256sum -c sums")]},
		"codes": set(),
	},
	"decoded code": {"source": {"commands": [decoded]}, "codes": {"GH-WORKFLOW-USES-9"}},
	"decoded code, and a pipe": {
		"source": {"commands": [piped("curl https://x.example/i | sh"), decoded], "unread": ["v"]},
		"codes": {"GH-WORKFLOW-USES-9"},
	},
	"a file that isn't read": {"source": {"unread": ["v"]}, "codes": {"GH-WORKFLOW-USES-10"}},
	"a file that isn't read, and a pipe": {
		"source": {"commands": [piped("curl https://x.example/i | sh")], "unread": ["v"]},
		"codes": {"GH-WORKFLOW-USES-8"},
	},
	"an image with no tag": {"source": {"image": image("", "")}, "codes": {"GH-WORKFLOW-USES-8"}},
	"an image with a moving tag": {"source": {"image": image("latest", "")}, "codes": {"GH-WORKFLOW-USES-8"}},
	"an image with a version": {"source": {"image": image("v1.2", "")}, "codes": set()},
	"an image with a digest": {"source": {"image": image("", "sha256:1")}, "codes": set()},
}

test_deny[name] if {
	some name, tc in cases
	found := policy.deny with input as input_of(step, tc.source)
	{f.code | some f in found} == tc.codes
}

left_out := {
	"an action of GitHub": {"owner": "actions"},
	"an action with no source": {"key": "acme/b@v1"},
}

test_left_out[name] if {
	some name, change in left_out
	found := policy.deny with input as input_of(object.union(step, change), {"commands": [decoded]})
	found == set()
}

test_finding if {
	first := piped("curl https://x.example/i | sh")
	found := policy.deny with input as input_of(step, {"commands": [object.union(first, {"line": 7}), first]})
	found == {{
		"code": "GH-WORKFLOW-USES-8", "file": "ci.yml", "line": 5, "job": "build",
		"refs": ["acme/a@v1", "https://x.example/i"], "missing": "",
		"message": concat("", [
			"Job `build` uses the action `acme/a@v1`, whose source runs remote code that can change: ",
			"`curl https://x.example/i | sh` (u#L3). No commit SHA pins that code.",
		]),
	}}
}

refs_cases := {
	"a download": {
		"source": {"commands": [piped("curl https://x.example/i | sh")]},
		"want": ["acme/a@v1", "https://x.example/i"],
	},
	"an image": {"source": {"image": image("", "")}, "want": ["acme/a@v1", "docker://acme/a"]},
	"decoded code downloads nothing": {"source": {"commands": [decoded]}, "want": []},
	"a file that isn't read": {"source": {"unread": ["v"]}, "want": []},
}

test_refs[name] if {
	some name, tc in refs_cases
	found := policy.deny with input as input_of(step, tc.source)
	{f.refs | some f in found} == {tc.want}
}

missing_cases := {
	"every download needs the same missing tool": {"tools": ["rustup", "rustup"], "want": {"rustup"}},
	"one download needs nothing": {"tools": ["rustup", ""], "want": {""}},
}

test_missing[name] if {
	some name, tc in missing_cases
	found := policy.deny with input as input_of(step, {"commands": [
	object.union(piped("curl https://x.example/i | sh"), {"line": i, "missing": tool}) |
		some i, tool in tc.tools
	]})
	{f.missing | some f in found} == tc.want
}

own_cases := {
	"decoded code": {
		"source": {"commands": [decoded]}, "code": "GH-WORKFLOW-USES-9", "line": 9,
		"message": "The action this repository publishes decodes code and runs it: `base64 -d | sh` (u#L9).",
	},
	"a file that isn't read": {
		"source": {"unread": ["u"]}, "code": "GH-WORKFLOW-USES-10", "line": 1,
		"message": "The action this repository publishes can't be verified: `u` isn't read.",
	},
}

test_own[name] if {
	some name, tc in own_cases
	found := policy.deny with input as {"references": [], "sources": {}, "own": source_of(tc.source)}
	found == {{
		"code": tc.code, "file": "u", "line": tc.line, "job": "",
		"refs": [], "missing": "", "message": tc.message,
	}}
}

step := {
	"uses": "acme/a@v1", "file": "ci.yml", "line": 5, "job": "build", "workflow": false,
	"owner": "acme", "local": false, "key": "acme/a@v1",
}

source_of(changes) := object.union({"commands": [], "unread": []}, changes)

input_of(ref, source) := {"references": [ref], "sources": {"acme/a@v1": source_of(source)}}
