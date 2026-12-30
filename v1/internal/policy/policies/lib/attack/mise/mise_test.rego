package lib.attack.mise_test

import data.lib.attack.mise

node := {"tool": "node", "source": "node", "project": "", "platforms": []}

installing := {
	"mise install",
	"mise i",
	"mise install node",
	"mise install node@24 jq",
	"mise install -j 4",
	"mise install -j 4 node",
	"mise -C app install",
	"mise --cd=app -y run build",
	"mise run build",
	"mise r build",
	"mise tasks run build",
	"mise exec -- npm ci",
	"mise x -- tool --locked",
	"mise x node -- npm ci",
	"mise x -- cargo build --locked",
	"mise exec -c 'cargo build --locked'",
	"mise exec --command='npm ci'",
	"mise exec -c 'npm ci'",
	"mise bootstrap",
	"mise run build --locked",
	"mise run build -n",
	"timeout 60 mise install",
	"command mise install",
	"mise -j 4 install",
	"mise --log-level debug install node",
	"mise install --minimum-release-age 7d",
	"mise install nodejs",
	"mise install core:node@24",
	"sudo -E mise install",
	"CI=1 ~/.local/bin/mise install",
}

test_installs[command] if {
	some command in installing
	mise.installed([node], {"text": command, "folder": "."}, "", {"linux"}) == {node}
}

not_installing := {
	"mise install --locked",
	"mise run --skip-tools build",
	"mise install jq",
	"mise install --dry-run",
	"mise x jq -- jq .",
	"mise install -n",
	"mise --locked run build",
	"mise run --locked build",
	"mise run -j 4 --skip-tools build",
	"mise exec --locked -- npm ci",
	"mise install npm:node@1",
	"mise --version",
	"mise ls",
	"mise use node",
	"mise trust",
	"echo mise install",
	"npm install",
}

test_installs_nothing[command] if {
	some command in not_installing
	mise.installed([node], {"text": command, "folder": "."}, "", {"linux"}) == set()
}

scoped := {"tool": "npm:@acme/x", "source": "npm:@acme/x", "project": "", "platforms": []}

test_a_scoped_tool[command] if {
	some command in {"mise install npm:@acme/x", "mise install npm:@acme/x@1.2"}
	mise.installed([scoped], {"text": command, "folder": "."}, "", {"linux"}) == {scoped}
}

folders := {
	"the root": {"project": "", "folder": "app", "want": true},
	"the folder": {"project": "app", "folder": "app", "want": true},
	"a folder below": {"project": "app", "folder": "app/x", "want": true},
	"a folder above": {"project": "app", "folder": ".", "want": false},
	"outside of the repository": {"project": "", "folder": "/tmp", "want": false},
	"a folder nobody knows": {"project": "", "folder": "$?", "want": false},
	"a folder with the same start": {"project": "app", "folder": "apple", "want": false},
}

test_folders[name] if {
	some name, tc in folders
	command := {"text": "mise install", "folder": tc.folder}
	found := mise.installed([object.union(node, {"project": tc.project})], command, "", {"linux"})
	{true | count(found) == 1} == {true | tc.want}
}

platforms := {
	"the same": {"tool": ["linux-x64"], "job": {"linux-x64"}, "want": true},
	"another system": {"tool": ["macos-arm64"], "job": {"linux-x64"}, "want": false},
	"another architecture": {"tool": ["linux-arm64"], "job": {"linux-x64"}, "want": false},
	"an architecture nobody knows": {"tool": ["linux-arm64"], "job": {"linux"}, "want": true},
	"a system only": {"tool": ["linux"], "job": {"linux-x64"}, "want": true},
	"nothing said": {"tool": [], "job": {"linux"}, "want": true},
	"a variant": {"tool": ["linux-x64-musl"], "job": {"linux-x64"}, "want": true},
	"one of several": {"tool": ["macos", "linux"], "job": {"linux"}, "want": true},
}

test_platforms[name] if {
	command := {"text": "mise install", "folder": "."}
	some name, tc in platforms
	found := mise.installed([object.union(node, {"platforms": tc.tool})], command, "", tc.job)
	{true | count(found) == 1} == {true | tc.want}
}

test_locked_by_the_shell if {
	command := {"text": "mise install", "folder": ".", "env": {"MISE_LOCKED": "1"}}
	mise.installed([node], command, "", {"linux"}) == set()
	mise.installed([node], object.remove(command, ["env"]), "1", {"linux"}) == set()
	mise.installed([node], object.union(command, {"env": {"MISE_LOCKED": "0"}}), "1", {"linux"}) == {node}
}

test_locked if {
	{value | some value in ["1", "TRUE", "yes", "", "0", "$X"]; mise.locked(value)} == {"1", "TRUE", "yes"}
}

owners := {
	"github:Acme/x": {["github.com", "acme"]},
	"ubi:acme/x": {["github.com", "acme"]},
	"aqua:acme/x/y": {["github.com", "acme"]},
	"gitlab:acme/x": {["gitlab.com", "acme"]},
	"npm:@acme/x": set(),
	"core:node": set(),
	"node": set(),
}

test_owner[source] if {
	some source, want in owners
	{owner | owner := mise.owner(source)} == want
}

test_named if {
	mise.named({node, object.union(node, {"project": "app"})}, "mise.toml") == "`node`"
	mise.named({node, object.union(node, {"tool": "jq"})}, "mise.toml") == "one of the 2 mise tools of `mise.toml`"
}

test_unverified if {
	contains(mise.unverified("MISE-LOCKFILE-6"), "no checksum")
	contains(mise.unverified("MISE-LOCKFILE-3"), "no lockfile entry")
}
