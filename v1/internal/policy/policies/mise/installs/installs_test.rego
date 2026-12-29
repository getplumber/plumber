package mise.installs_test

import data.mise.installs

config := {"project": "app", "environment": ""}

node := {"name": "node", "request": "24", "unquoted": false, "platforms": ["linux"]}

changed(changes) := object.union(node, changes)

declared := {
	"a tool": {"tools": [node], "want": ["node"]},
	"a template": {"tools": [changed({"request": "{{ env.X }}"})], "want": []},
	"a version mise rejects": {"tools": [changed({"unquoted": true})], "want": []},
	"a local folder": {"tools": [changed({"request": "path:/opt/node"})], "want": []},
	"what the runner has": {"tools": [changed({"request": "system"})], "want": []},
	"a config for MISE_ENV": {"config": {"environment": "ci"}, "tools": [node], "want": []},
	"the locked mode": {"config": {"locked_mode": true}, "tools": [node], "want": []},
	"asdf's file": {"config": {"environment": ""}, "tools": [node], "want": ["node"]},
}

test_declared[name] if {
	some name, tc in declared
	found := installs.declared(object.union(config, object.get(tc, "config", {})), tc.tools)
	[install.tool | some install in found] == tc.want
}

test_declared_fields if {
	installs.declared(config, [node]) == [{"tool": "node", "source": "node", "project": "app", "platforms": ["linux"]}]
}

test_locked if {
	found := installs.locked({"name": "age", "backend": "aqua:a/age"}, {"", "app"}, ["linux-x64"])
	{install.project | some install in found} == {"", "app"}
	{install.source | some install in found} == {"aqua:a/age"}
	{install.platforms | some install in found} == {["linux-x64"]}
}
