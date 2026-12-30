package lib.commands_test

import data.lib.commands

running := {
	"./scripts/test.sh",
	"scripts/test.sh",
	"npm ci",
	"npm run build --ignore-scripts",
	"npm test --ignore-scripts",
	"make build",
	"yarn",
	"sudo -E timeout 60 go test ./...",
	"env CI=1 make",
	"go run ./cmd/tool",
	"mise run build",
	"mise -C app run build",
	"mise --cd=app -y install",
	"mise tasks run build",
	"mise watch build",
	"mise bootstrap",
	"python -m pip install -r requirements.txt",
	"python -m pytest",
	"pip install .",
	"bash -x scripts/build.sh",
	"docker build -t app .",
	"docker buildx build .",
	"cargo install --path .",
	"source ./env.sh",
	". scripts/env",
	"bash scripts/build",
}

test_runs_code[command] if {
	some command in running
	commands.runs_code(["echo hi", command])
}

not_running := {
	"npm ci --ignore-scripts",
	"npm ci --no-audit --ignore-scripts",
	"yarn install --ignore-scripts",
	"yarn --ignore-scripts",
	"npm install left-pad --ignore-scripts",
	"npm config set registry https://example.com",
	"echo make",
	"npm install -g pnpm",
	"make --version",
	"cargo install cargo-nextest",
	"docker buildx create --use",
	". venv/bin/activate",
	"perl -pe s/a/b/ body.md",
	"source /etc/profile",
	"pip install twine",
	"go vet ./...",
	"go run example.com/tool@v1",
	"python3 -m http.server 8000",
	"bash /tmp/install.sh",
	"/usr/bin/tool",
	"gtg 12 --repo o/r",
}

test_not_runs_code[command] if {
	some command in not_running
	not commands.runs_code([command])
}

test_runs_code_after_a_safe_install if commands.runs_code(["npm ci --ignore-scripts", "npm test"])

test_harmless if {
	commands.harmless([])
	commands.harmless(["set -e", "git rev-parse HEAD", "[ -n $SHA ]", "echo $SHA"])
	not commands.harmless(["echo hi", "gtg 12"])
	not commands.harmless(["github-tool"])
}
