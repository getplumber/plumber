package capability

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestCommands(t *testing.T) {
	t.Parallel()
	type want struct {
		folder string
		script string
		into   string
		paths  []string
	}
	tests := []struct {
		name   string
		text   string
		folder string
		want   want
	}{
		{name: "at the root", text: "npm ci", want: want{folder: ".", into: "."}},
		{name: "in the folder of the step", text: "npm ci", folder: "./app/", want: want{folder: "app", into: "app"}},
		{name: "after cd", text: "cd app && npm ci", want: want{folder: "app", into: "app"}},
		{name: "after cd and back", text: "cd app; cd ..; npm ci", want: want{folder: ".", into: "."}},
		{name: "after cd in a subshell", text: "(cd app && ls) && npm ci", want: want{folder: ".", into: "."}},
		{name: "after cd to a folder nobody knows", text: "cd -\nnpm ci", want: want{folder: "$?", into: "$?"}},
		{name: "after cd alone", text: "cd --\nnpm ci", want: want{folder: "~", into: "~"}},
		{name: "in a script in a script", text: `cd app; bash -c "cd x; npm ci"`, want: want{folder: "app/x", into: "app/x"}},
		{name: "after a script in a script", text: `bash -c "cd x"; npm ci`, want: want{folder: ".", into: "."}},
		{name: "a folder option", text: "make -C dist all", want: want{folder: "dist", into: "."}},
		{name: "a folder option of mise", text: "mise -C app run build", want: want{folder: "app", into: "."}},
		{name: "the workspace of GitLab", text: "cd ${CI_PROJECT_DIR}/app && mise run build", folder: "x", want: want{folder: "app", into: "app"}},
		{name: "a long folder option", text: "npm ci --prefix=dist", want: want{folder: "dist", into: "."}},
		{name: "a script", text: "./dist/x.sh", want: want{folder: ".", script: "dist/x.sh", into: "."}},
		{name: "a script of the workspace", text: `bash "$GITHUB_WORKSPACE/dist/x.sh"`, folder: "app", want: want{folder: "app", script: "dist/x.sh", into: "app", paths: []string{"dist/x.sh"}}},
		{name: "a script in a temporary folder", text: `bash "${RUNNER_TEMP}/x.sh"`, want: want{folder: ".", script: "$RUNNER_TEMP/x.sh", into: ".", paths: []string{"$RUNNER_TEMP/x.sh"}}},
		{name: "a script that leaves the folder", text: "cd dist; ../x.sh", want: want{folder: "dist", script: "x.sh", into: "dist"}},
		{name: "a wrapped script", text: "A=1 sudo -E timeout 5 /bin/bash -euo pipefail dist/x.sh", want: want{folder: ".", script: "dist/x.sh", into: ".", paths: []string{"dist/x.sh"}}},
		{name: "a folder that node runs", text: "node -r x dist", want: want{folder: ".", script: "dist", into: "."}},
		{name: "a script that is downloaded", text: "bash <(curl -s https://a.b/c) -f x", want: want{folder: ".", into: "."}},
		{name: "a script from the input", text: "bash -s -- -b /usr/local/bin", want: want{folder: ".", into: ".", paths: []string{"/usr/local/bin"}}},
		{name: "code in an option", text: "perl -pe s/a/b/ body.md", want: want{folder: ".", into: ".", paths: []string{"s/a/b"}}},
		{name: "a module", text: "python3 -m build", want: want{folder: ".", into: "."}},
		{name: "a version", text: "node --version", want: want{folder: ".", into: "."}},
		{name: "a jar", text: "java -jar x.jar", want: want{folder: ".", script: "x.jar", into: "."}},
		{name: "a file that deno runs", text: "deno run -A x.ts", want: want{folder: ".", script: "x.ts", into: "."}},
		{name: "a task of bun", text: "bun run build", want: want{folder: ".", into: "."}},
		{name: "a place to extract", text: "unzip -q x.zip -d out", want: want{folder: ".", into: "out", paths: []string{"x.zip"}}},
		{name: "a place to extract, attached", text: "unzip -dout x.zip", want: want{folder: ".", into: "out", paths: []string{"x.zip"}}},
		{name: "what isn't a file", text: "npm install @acme/x https://a.b/c .", want: want{folder: ".", into: ".", paths: []string{"."}}},
		{name: "a part that isn't known", text: "ls $(pwd)/x", want: want{folder: ".", into: ".", paths: []string{"$(pwd)/x"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, _, parsed := Commands(tt.text, Shell{Folder: tt.folder})
			assert.True(t, parsed)
			last := got[len(got)-1]
			if last.Text == "pwd" || strings.HasPrefix(last.Text, "curl") {
				last = got[0]
			}
			if tt.want.paths == nil {
				tt.want.paths = []string{}
			}
			assert.Equal(t, tt.want, want{folder: last.Folder, script: last.Script, into: last.Into, paths: last.Paths})
		})
	}
}

func TestCommandsShell(t *testing.T) {
	t.Parallel()
	on := map[string]string{"A": "1"}
	type want struct {
		env map[string]string
		to  Shell
	}
	tests := []struct {
		name string
		text string
		want want
	}{
		{name: "the same shell", text: "npm ci", want: want{to: Shell{Folder: "app"}}},
		{name: "after cd", text: "cd web; npm ci", want: want{to: Shell{Folder: "app/web"}}},
		{name: "after a subshell", text: "(cd web; export A=1); npm ci", want: want{to: Shell{Folder: "app"}}},
		{name: "a variable of the command", text: `A="1" npm ci`, want: want{env: on, to: Shell{Folder: "app"}}},
		{name: "an exported variable", text: "export A=1 B\nnpm ci", want: want{env: on, to: Shell{Folder: "app", Env: on}}},
		{name: "a variable given to env", text: "env A=1 npm ci", want: want{env: on, to: Shell{Folder: "app"}}},
		{name: "a variable given to a script", text: `A=1 bash -c "npm ci"`, want: want{env: on, to: Shell{Folder: "app"}}},
		{name: "a variable removed", text: "export A=1; unset A; npm ci", want: want{env: map[string]string{}, to: Shell{Folder: "app", Env: map[string]string{}}}},
		{name: "a script in a script", text: `export A=1; bash -c "export A=2"; npm ci`, want: want{env: on, to: Shell{Folder: "app", Env: on}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			commands, to, _ := Commands(tt.text, Shell{Folder: "app"})
			assert.Equal(t, tt.want, want{env: commands[len(commands)-1].Env, to: to})
		})
	}
}

func TestFolder(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		want string
	}{
		{name: "", want: "."},
		{name: "./dist/", want: "dist"},
		{name: "${GITHUB_WORKSPACE}", want: "."},
		{name: "$GITHUB_WORKSPACE/dist", want: "dist"},
		{name: "$GITHUB_WORKSPACES/dist", want: "$GITHUB_WORKSPACES/dist"},
		{name: "${RUNNER_TEMP}/x", want: "$RUNNER_TEMP/x"},
		{name: "/tmp/x/", want: "/tmp/x"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, Folder(tt.name))
		})
	}
}
