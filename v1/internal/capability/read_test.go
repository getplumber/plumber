package capability

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestRead(t *testing.T) {
	t.Parallel()
	type want struct {
		commands []string
		paths    []string
		images   []string
	}
	tests := []struct {
		name string
		text string
		want want
	}{
		{name: "a script", text: "./scripts/scan.sh", want: want{commands: []string{"./scripts/scan.sh"}, paths: []string{"scripts/scan.sh"}}},
		{name: "sh and its arguments", text: "sh scripts/scan.sh --fast", want: want{commands: []string{"sh scripts/scan.sh --fast"}, paths: []string{"scripts/scan.sh"}}},
		{name: "bash", text: "bash ./ci/secrets.bash", want: want{commands: []string{"bash ./ci/secrets.bash"}, paths: []string{"ci/secrets.bash"}}},
		{name: "source", text: "source tools/env.sh", want: want{commands: []string{"source tools/env.sh"}, paths: []string{"tools/env.sh"}}},
		{name: "dot", text: ". ./tools/env.sh", want: want{commands: []string{". ./tools/env.sh"}, paths: []string{"tools/env.sh"}}},
		{name: "an assignment first", text: "FOO=1 ./scripts/scan.sh", want: want{commands: []string{"FOO=1 ./scripts/scan.sh", "./scripts/scan.sh"}, paths: []string{"scripts/scan.sh"}}},
		{name: "an assignment alone", text: "FOO=1", want: want{commands: []string{"FOO=1"}}},
		{name: "an empty name", text: "=x ./a.sh", want: want{commands: []string{"=x ./a.sh"}}},
		{name: "a name with a dash", text: "F-O=1 ./a.sh", want: want{commands: []string{"F-O=1 ./a.sh"}}},
		{name: "an absolute path", text: "/usr/local/bin/scan.sh", want: want{commands: []string{"/usr/local/bin/scan.sh"}}},
		{name: "a parent path", text: "../outside/scan.sh", want: want{commands: []string{"../outside/scan.sh"}}},
		{name: "a tool", text: "gitleaks detect", want: want{commands: []string{"gitleaks detect"}}},
		{name: "python", text: "python scripts/scan.py", want: want{commands: []string{"python scripts/scan.py"}}},
		{name: "bash -x", text: "bash -x ci/scan.sh", want: want{commands: []string{"bash -x ci/scan.sh"}, paths: []string{"ci/scan.sh"}}},
		{name: "sh -eu", text: "sh -eu scan.sh", want: want{commands: []string{"sh -eu scan.sh"}, paths: []string{"scan.sh"}}},
		{name: "bash -euo pipefail", text: "bash -euo pipefail scan.sh", want: want{commands: []string{"bash -euo pipefail scan.sh"}, paths: []string{"scan.sh"}}},
		{name: "bash --", text: "bash -- scan.sh", want: want{commands: []string{"bash -- scan.sh"}, paths: []string{"scan.sh"}}},
		{name: "bash -c runs its string", text: "bash -c \"./scan.sh\"", want: want{commands: []string{"bash -c \"./scan.sh\"", "./scan.sh"}, paths: []string{"scan.sh"}}},
		{name: "sh -x -c", text: "sh -x -c 'gitleaks detect'", want: want{commands: []string{"sh -x -c 'gitleaks detect'", "gitleaks detect"}}},
		{name: "bash -c without a string", text: "bash -c", want: want{commands: []string{"bash -c"}}},
		{name: "bash alone", text: "bash -x", want: want{commands: []string{"bash -x"}}},
		{name: "cd then a script", text: "cd ci && ./scan.sh", want: want{commands: []string{"cd ci && ./scan.sh", "cd ci", "./scan.sh"}, paths: []string{"ci/scan.sh"}}},
		{name: "&&", text: "make prep && ./scripts/scan.sh", want: want{commands: []string{"make prep && ./scripts/scan.sh", "make prep", "./scripts/scan.sh"}, paths: []string{"scripts/scan.sh"}}},
		{name: "||", text: "make prep || ./scripts/scan.sh", want: want{commands: []string{"make prep || ./scripts/scan.sh", "make prep", "./scripts/scan.sh"}, paths: []string{"scripts/scan.sh"}}},
		{name: "a pipe", text: "echo 'a;b' | ./scripts/scan.sh", want: want{commands: []string{"echo 'a;b' | ./scripts/scan.sh", "echo 'a;b'", "./scripts/scan.sh"}, paths: []string{"scripts/scan.sh"}}},
		{name: "a semicolon", text: "./scripts/scan.sh;", want: want{commands: []string{"./scripts/scan.sh;", "./scripts/scan.sh"}, paths: []string{"scripts/scan.sh"}}},
		{name: "cd to an absolute path", text: "cd /opt && ./scan.sh", want: want{commands: []string{"cd /opt && ./scan.sh", "cd /opt", "./scan.sh"}}},
		{name: "cd to the parent", text: "cd .. && ./scan.sh", want: want{commands: []string{"cd .. && ./scan.sh", "cd ..", "./scan.sh"}}},
		{name: "cd to a variable", text: "cd $DIR && ./scan.sh", want: want{commands: []string{"cd $DIR && ./scan.sh", "cd $DIR", "./scan.sh"}}},
		{name: "cd with two arguments", text: "cd a b && ./scan.sh", want: want{commands: []string{"cd a b && ./scan.sh", "cd a b", "./scan.sh"}}},
		{name: "lines", text: "set -e\n./scripts/scan.sh\n", want: want{commands: []string{"set -e", "./scripts/scan.sh"}, paths: []string{"scripts/scan.sh"}}},
		{name: "CRLF", text: "set -e\r\n./scripts/scan.sh\r\n", want: want{commands: []string{"set -e", "./scripts/scan.sh"}, paths: []string{"scripts/scan.sh"}}},
		{name: "cd on its own line", text: "cd ci\n./scan.sh\n", want: want{commands: []string{"cd ci", "./scan.sh"}, paths: []string{"ci/scan.sh"}}},
		{name: "a comment", text: "# ./scripts/scan.sh"},
		{name: "a trailing comment", text: "echo hi # ./scripts/scan.sh", want: want{commands: []string{"echo hi"}}},
		{name: "two scripts", text: "./ci/setup.sh\n./ci/scan.sh\n", want: want{commands: []string{"./ci/setup.sh", "./ci/scan.sh"}, paths: []string{"ci/setup.sh", "ci/scan.sh"}}},
		{name: "cd in the middle", text: "./a.sh && cd ci && ./b.sh; sh c.sh", want: want{commands: []string{"./a.sh && cd ci && ./b.sh; sh c.sh", "./a.sh", "cd ci", "./b.sh", "sh c.sh"}, paths: []string{"a.sh", "ci/b.sh", "ci/c.sh"}}},
		{name: "cd stops", text: "./a.sh && cd /opt && ./b.sh", want: want{commands: []string{"./a.sh && cd /opt && ./b.sh", "./a.sh", "cd /opt", "./b.sh"}, paths: []string{"a.sh"}}},
		{name: "if", text: "if [ -f x ]; then ./scan.sh; fi", want: want{commands: []string{"if [ -f x ]; then ./scan.sh; fi", "[ -f x ]", "./scan.sh"}, paths: []string{"scan.sh"}}},
		{name: "!", text: "! ./scan.sh", want: want{commands: []string{"! ./scan.sh", "./scan.sh"}, paths: []string{"scan.sh"}}},
		{name: "time", text: "time ./scan.sh", want: want{commands: []string{"time ./scan.sh", "./scan.sh"}, paths: []string{"scan.sh"}}},
		{name: "a command substitution", text: "x=$(./scan.sh)", want: want{commands: []string{"x=$(./scan.sh)", "./scan.sh"}, paths: []string{"scan.sh"}}},
		{name: "a heredoc", text: "cat <<EOF > notes.txt\n./notrun.sh\ndocker run img\nEOF", want: want{commands: []string{"cat <<EOF > notes.txt", "./notrun.sh", "docker run img", "EOF", "cat"}, paths: []string{"notrun.sh"}, images: []string{"img"}}},
		{name: "a multi-line string", text: "echo \"\n./notrun.sh\n\"", want: want{commands: []string{"echo \"", "./notrun.sh", "\"", "echo \"\n./notrun.sh\n\""}, paths: []string{"notrun.sh"}}},
		{name: "a heredoc piped to bash", text: "cat <<EOF | bash\ncd ci\n./run.sh\nEOF", want: want{commands: []string{"cat <<EOF | bash", "cd ci", "./run.sh", "EOF", "cat", "bash"}, paths: []string{"ci/run.sh"}}},
		{name: "a heredoc read by bash", text: "bash <<-'EOF'\n\t./run.sh\n\tEOF", want: want{commands: []string{"bash <<-'EOF'", "./run.sh", "EOF", "bash"}, paths: []string{"run.sh"}}},
		{name: "docker run over lines", text: "docker run \\\n  --rm \\\n  img:1 \\\n  arg", want: want{commands: []string{"docker run \\", "--rm \\", "img:1 \\", "arg", "docker run --rm img:1 arg"}, images: []string{"\\", "img:1"}}},
		{name: "cd in a subshell", text: "(cd ci && ./a.sh); ./b.sh", want: want{commands: []string{"(cd ci && ./a.sh); ./b.sh", "cd ci", "./a.sh", "./b.sh"}, paths: []string{"b.sh", "ci/a.sh"}}},
		{name: "cd in a command substitution", text: "x=$(cd ci && ./a.sh); ./b.sh", want: want{commands: []string{"x=$(cd ci && ./a.sh); ./b.sh", "cd ci", "./a.sh", "./b.sh"}, paths: []string{"b.sh", "ci/a.sh"}}},
		{name: "cd stops in a subshell only", text: "x=$(cd \"$(dirname \"$0\")\" && pwd); ./b.sh", want: want{commands: []string{"x=$(cd \"$(dirname \"$0\")\" && pwd); ./b.sh", "cd \"$(dirname \"$0\")\"", "dirname \"$0\"", "pwd", "./b.sh"}, paths: []string{"b.sh"}}},
		{name: "docker run in sh -c", text: "sh -c \"nerdctl run --rm zricethezav/gitleaks:v8.18.0\"", want: want{commands: []string{"sh -c \"nerdctl run --rm zricethezav/gitleaks:v8.18.0\"", "nerdctl run --rm zricethezav/gitleaks:v8.18.0"}, images: []string{"zricethezav/gitleaks:v8.18.0"}}},
		{name: "docker run in echo", text: "echo \"docker run img\"", want: want{commands: []string{"echo \"docker run img\""}, images: []string{"img"}}},
		{name: "sudo docker run", text: "sudo /usr/bin/docker run img", want: want{commands: []string{"sudo /usr/bin/docker run img"}, images: []string{"img"}}},
		{name: "PowerShell", text: "Write-Host 'hi'; & ./scan.ps1 -Param @{a=1}", want: want{commands: []string{"Write-Host 'hi'; & ./scan.ps1 -Param @{a=1}"}}},
		{name: "an input", text: "./scan.sh $[[ inputs.level ]]", want: want{commands: []string{"./scan.sh $[[ inputs.level ]]"}, paths: []string{"scan.sh"}}},
		{name: "an unclosed quote", text: "echo \"unclosed\n./scan.sh", want: want{commands: []string{"echo \"unclosed", "./scan.sh"}, paths: []string{"scan.sh"}}},
		{name: "an if over two entries", text: "if ! ./scan.sh; then", want: want{commands: []string{"if ! ./scan.sh; then"}}},
		{name: "docker run in a line that doesn't parse", text: "docker run --rm img $[[ inputs.x ]]", want: want{commands: []string{"docker run --rm img $[[ inputs.x ]]"}, images: []string{"img"}}},
		{name: "a comment without a space", text: "#./scripts/scan.sh", want: want{}},
		{name: "a comment line", text: "# old\n./scripts/scan.sh\n", want: want{commands: []string{"./scripts/scan.sh"}, paths: []string{"scripts/scan.sh"}}},
		{name: "bash -o pipefail", text: "bash -o pipefail scan.sh", want: want{commands: []string{"bash -o pipefail scan.sh"}, paths: []string{"scan.sh"}}},
		{name: "bash -o alone", text: "bash -o", want: want{commands: []string{"bash -o"}}},
		{name: "sh -e", text: "sh -e ci/scan.sh", want: want{commands: []string{"sh -e ci/scan.sh"}, paths: []string{"ci/scan.sh"}}},
		{name: "a quoted cd", text: "cd \"ci\" && './a.sh'", want: want{commands: []string{"cd \"ci\" && './a.sh'", "cd \"ci\"", "'./a.sh'"}, paths: []string{"ci/a.sh"}}},
		{name: "a shell by its path", text: "/bin/bash ci/scan.sh", want: want{commands: []string{"/bin/bash ci/scan.sh"}, paths: []string{"ci/scan.sh"}}},
		{name: "cd in sh -c", text: "sh -c \"cd ci\"; ./a.sh", want: want{commands: []string{"sh -c \"cd ci\"; ./a.sh", "sh -c \"cd ci\"", "cd ci", "./a.sh"}, paths: []string{"a.sh"}}},
		{name: "cd in a heredoc sent to bash", text: "cat <<EOF | bash\ncd ci\nEOF\n./a.sh", want: want{commands: []string{"cat <<EOF | bash", "cd ci", "EOF", "./a.sh", "cat", "bash"}, paths: []string{"ci/a.sh", "a.sh"}}},
		{name: "cd in a pipe", text: "cd ci | true; ./a.sh", want: want{commands: []string{"cd ci | true; ./a.sh", "cd ci", "true", "./a.sh"}, paths: []string{"ci/a.sh", "a.sh"}}},
		{name: "a heredoc to bash -o pipefail", text: "bash -o pipefail <<EOF\n./run.sh\nEOF", want: want{commands: []string{"bash -o pipefail <<EOF", "./run.sh", "EOF", "bash -o pipefail"}, paths: []string{"run.sh"}}},
		{name: "a heredoc to sudo bash", text: "cat <<EOF | sudo bash\n./run.sh\nEOF", want: want{commands: []string{"cat <<EOF | sudo bash", "./run.sh", "EOF", "cat", "sudo bash"}, paths: []string{"run.sh"}}},
		{name: "docker run with a variable", text: "docker run --rm $IMAGE", want: want{commands: []string{"docker run --rm $IMAGE"}, images: []string{"$IMAGE"}}},
		{name: "heredocs nested past the limit", text: "bash <<E0\nbash <<E1\nbash <<E2\nbash <<E3\nbash <<E4\nbash <<E5\nbash <<E6\nbash <<E7\nbash <<E8\nbash <<E9\n./x.sh\nE9\nE8\nE7\nE6\nE5\nE4\nE3\nE2\nE1\nE0\n", want: want{commands: []string{"bash <<E0", "bash <<E1", "bash <<E2", "bash <<E3", "bash <<E4", "bash <<E5", "bash <<E6", "bash <<E7", "bash <<E8", "bash <<E9", "./x.sh", "E9", "E8", "E7", "E6", "E5", "E4", "E3", "E2", "E1", "E0", "bash"}, paths: []string{"x.sh"}}},
		{name: "16 cd", text: strings.Repeat("cd a && ", 16) + "./x.sh", want: want{commands: []string{"cd a && cd a && cd a && cd a && cd a && cd a && cd a && cd a && cd a && cd a && cd a && cd a && cd a && cd a && cd a && cd a && ./x.sh", "cd a", "./x.sh"}, paths: []string{"a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/x.sh"}}},
		{name: "17 cd", text: strings.Repeat("cd a && ", 17) + "./x.sh", want: want{commands: []string{"cd a && cd a && cd a && cd a && cd a && cd a && cd a && cd a && cd a && cd a && cd a && cd a && cd a && cd a && cd a && cd a && cd a && ./x.sh", "cd a", "./x.sh"}}},
		{name: "a long cd", text: "cd " + strings.Repeat("a", 1024) + " && ./x.sh", want: want{commands: []string{"cd aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa && ./x.sh", "cd aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "./x.sh"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := Read(tt.text)
			assert.Equal(t, tt.want, want{commands: got.Commands, paths: got.Paths, images: got.Images})
		})
	}
}
