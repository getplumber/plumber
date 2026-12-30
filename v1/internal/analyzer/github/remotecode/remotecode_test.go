package remotecode

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestCommands(t *testing.T) {
	t.Parallel()
	const main = "raw.githubusercontent.com/acme/b/main"
	type want struct {
		commands []string
		refs     [][]string
		lines    []int
		partial  bool
	}
	tests := []struct {
		name string
		text string
		want want
	}{
		{name: "nothing", text: "echo curl\n"},
		{name: "a pipe into a shell", text: "x\ncurl -s https://x.example/i | sudo bash -s\n", want: want{commands: []string{"piped curl -s https://x.example/i | sudo bash"}, refs: [][]string{{}}, lines: []int{2}}},
		{name: "a pipe into a shell with sudo's options", text: "curl -s https://x.example/i | sudo -E bash -", want: want{commands: []string{"piped curl -s https://x.example/i | sudo -E bash"}, refs: [][]string{{}}, lines: []int{1}}},
		{name: "a pipe into a shell by its path", text: "curl x | /bin/dash", want: want{commands: []string{"piped curl x | /bin/dash"}, refs: [][]string{{}}, lines: []int{1}}},
		{name: "a pipe on the next line", text: "x\nRUN curl x \\\n  | sh\ncurl y | sh", want: want{commands: []string{"piped curl x | sh", "piped curl y | sh"}, refs: [][]string{{}, {}}, lines: []int{2, 4}}},
		{name: "a list of names", text: "/bot|curl|wget|python-requests|ruby/i"},
		{name: "a fetch in a substitution", text: "sh -c \"$(curl -fsSL x)\"\nbash <(curl y)\neval \"$(curl z)\"", want: want{commands: []string{"piped sh -c \"$(curl -fsSL x", "piped bash <(curl y", "piped eval \"$(curl z"}, refs: [][]string{{}, {}, {}}, lines: []int{1, 2, 3}}},
		{name: "a fetch in a variable", text: "x=$(curl y)\nsh -c 'a=$(curl z)'"},
		{name: "a file saved with the option first, then run", text: "curl -fsSLo get https://raw.githubusercontent.com/acme/b/main/get\n./get", want: want{commands: []string{"saved curl -fsSLo get https://raw.githubusercontent.com/acme/b/main/get ./g"}, refs: [][]string{{"main"}}, lines: []int{1}}},
		{name: "a file saved with a redirect, then run", text: "curl https://raw.githubusercontent.com/acme/b/main/get > get && sh get", want: want{commands: []string{"saved curl https://raw.githubusercontent.com/acme/b/main/get > get && sh g"}, refs: [][]string{{"main"}}, lines: []int{1}}},
		{name: "a file printed, then another command", text: "curl https://raw.githubusercontent.com/acme/b/main/get\nsh get"},
		{name: "a pipe into another command", text: "curl -s https://x.example/i | jq .sh\n"},
		{name: "a script of a branch", text: "u = 'https://" + main + "/install.sh'", want: want{commands: []string{"script " + main + "/install.sh"}, refs: [][]string{{"main"}}, lines: []int{1}}},
		{name: "a script of a full branch name", text: "https://raw.githubusercontent.com/acme/b/refs/heads/dev/i.py", want: want{commands: []string{"script raw.githubusercontent.com/acme/b/refs/heads/dev/i.py"}, refs: [][]string{{"dev"}}, lines: []int{1}}},
		{name: "a script on github.com", text: "https://github.com/acme/b/raw/v1/i.sh", want: want{commands: []string{"script github.com/acme/b/raw/v1/i.sh"}, refs: [][]string{{"v1"}}, lines: []int{1}}},
		{name: "a page about a script", text: "https://github.com/acme/b/blob/main/i.sh"},
		{
			name: "files saved, then run", text: "curl https://raw.githubusercontent.com/acme/b/v1/a -o a\nwget https://" + main + "/b -O b\nchmod +x b\n",
			want: want{
				commands: []string{
					"saved curl https://raw.githubusercontent.com/acme/b/v1/a -o a wget https://raw.githubusercontent.com/acme/b/main/b -O b chmod …",
					"saved wget https://" + main + "/b -O b chmod +x",
				},
				refs: [][]string{{"v1"}, {"main"}}, lines: []int{1, 2},
			},
		},
		{name: "a file saved, then a push", text: "curl https://" + main + "/v.json -o v.json\ngit push\n"},
		{name: "a file saved in one step and a command in another", text: "- run: curl https://" + main + "/b -o b\n- run: |\n    sh c\n"},
		{name: "text before the first step", text: "a: curl x | sh\nb:\n  - run: echo\n", want: want{commands: []string{"piped curl x | sh"}, refs: [][]string{{}}, lines: []int{1}}},
		{name: "a decoded pipe", text: "echo eA== | base64 -d | sh", want: want{commands: []string{"decoded base64 -d | sh"}, refs: [][]string{{}}, lines: []int{1}}},
		{name: "a reversed pipe", text: "echo x | rev | sh", want: want{commands: []string{"decoded rev | sh"}, refs: [][]string{{}}, lines: []int{1}}},
		{name: "a reversed string", text: "rev<<<'hs' | bash", want: want{commands: []string{"decoded rev<<<'hs' | bash"}, refs: [][]string{{}}, lines: []int{1}}},
		{name: "a reversed substitution", text: "$(echo x | rev) | sh", want: want{commands: []string{"decoded rev) | sh"}, refs: [][]string{{}}, lines: []int{1}}},
		{name: "a function called rev", text: "return rev(16|sh)"},
		{name: "a decoded text that is evaluated", text: "eval(atob('eA=='))", want: want{commands: []string{"decoded eval(atob("}, refs: [][]string{{}}, lines: []int{1}}},
		{name: "a decoded text that a shell evaluates", text: "eval \"$(echo eA== | base64 -d)\"", want: want{commands: []string{"decoded eval \"$(echo eA== | base64 -d"}, refs: [][]string{{}}, lines: []int{1}}},
		{name: "a decoded text next to a function", text: "new Function('return this')();Buffer.from(x,'base64')"},
		{name: "a long command", text: "curl " + strings.Repeat("a", 200) + " | sh", want: want{commands: []string{"piped curl " + strings.Repeat("a", 115) + "…"}, refs: [][]string{{}}, lines: []int{1}}},
		{name: "too many commands", text: strings.Repeat("curl x | sh\n", maxCommands+1), want: want{partial: true}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, complete := Commands(tt.text)
			assert.Equal(t, tt.want.partial, !complete)
			if tt.want.partial {
				assert.Len(t, got, maxCommands)
				return
			}
			var commands []string
			var refs [][]string
			var lines []int
			for _, c := range got {
				commands, refs, lines = append(commands, c.How+" "+c.Text), append(refs, c.Refs), append(lines, c.Line)
			}
			assert.Equal(t, tt.want.commands, commands)
			assert.Equal(t, tt.want.refs, refs)
			assert.Equal(t, tt.want.lines, lines)
		})
	}
}

func TestCommandsContext(t *testing.T) {
	t.Parallel()
	type want struct {
		command string
		around  string
	}
	tests := []struct {
		name string
		text string
		want want
	}{
		{name: "a fetch with its URL", text: "a; curl https://x/i | sh; curl https://x/v1.2/i", want: want{command: "curl https://x/i | sh", around: "a; curl https://x/i | sh; curl https://x/v1.2/i"}},
		{name: "a fetch with its URL in a variable", text: "b\nU=https://x; curl $U | sh; c", want: want{command: "U=https://x; curl $U | sh", around: "b\nU=https://x; curl $U | sh; c"}},
		{name: "another step", text: "- run: curl https://x/i | sh\n- run: sha256sum -c y", want: want{command: "curl https://x/i | sh", around: "- run: curl https://x/i | sh\n"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, _ := Commands(tt.text)
			assert.Equal(t, tt.want.command, got[0].Command)
			assert.Equal(t, tt.want.around, got[0].Around)
		})
	}
}

func TestCommandsScript(t *testing.T) {
	t.Parallel()
	type want struct {
		script string
	}
	tests := []struct {
		name string
		text string
		want want
	}{
		{name: "none", text: "curl x | sh -s -- y"},
		{name: "a local one", text: "curl x | sudo -E python3 -u gen.py y", want: want{script: "gen.py"}},
		{name: "an argument of the shell", text: "curl x | bash -s -- config.js"},
		{name: "a remote one", text: "curl x | node https://x.example/i.js", want: want{script: "https://x.example/i.js"}},
		{name: "one of a later pipe", text: "curl x | sh; cat y | sh z.sh"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, _ := Commands(tt.text)
			assert.Equal(t, tt.want.script, got[0].Script)
		})
	}
}

func TestCommandsMissing(t *testing.T) {
	t.Parallel()
	type want struct {
		missing string
	}
	tests := []struct {
		name string
		text string
		want want
	}{
		{name: "always run", text: "curl x | sh"},
		{name: "only without a tool", text: "if ! command -v rustup &>/dev/null; then\n  curl x | sh\nfi", want: want{missing: "rustup"}},
		{name: "only without a tool, on one line", text: "which gh > /dev/null || curl x | sh", want: want{missing: "gh"}},
		{name: "or for another reason", text: "if ! command -v rustup || [ $FORCE ]; then\n  curl x | sh\nfi"},
		{name: "in a group of commands", text: "command -v rustup || { curl x | sh; }", want: want{missing: "rustup"}},
		{name: "after the test", text: "if ! command -v rustup; then echo no; fi\ncurl x | sh"},
		{name: "with the tool", text: "if command -v rustup; then\n  curl x | sh\nfi"},
		{name: "in the else", text: "if ! command -v rustup; then echo no; else\n  curl x | sh\nfi"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, _ := Commands(tt.text)
			assert.Equal(t, tt.want.missing, got[0].Missing)
		})
	}
}

func TestMissingTool(t *testing.T) {
	t.Parallel()
	type want struct {
		tool string
	}
	tests := []struct {
		name string
		text string
		want want
	}{
		{name: "no download", text: "make"},
		{name: "one download", text: "if ! command -v rustup; then\n  curl x | sh\nfi", want: want{tool: "rustup"}},
		{name: "another one, always run", text: "if ! command -v rustup; then\n  curl x | sh\nfi\ncurl y | sh"},
		{name: "two tools", text: "which gh || curl x | sh\nwhich jq || curl y | sh"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.tool, MissingTool(tt.text))
		})
	}
}
