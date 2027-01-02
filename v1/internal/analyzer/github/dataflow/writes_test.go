package dataflow

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
)

const body = "github.event.issue.body"

func lastStep(t *testing.T, yaml string) (*Tracer, model.Job, model.Step) {
	t.Helper()
	w, err := model.Parse("ci.yml", []byte(yaml))
	require.NoError(t, err)
	job := w.Jobs[len(w.Jobs)-1]
	return New(w), job, job.Steps[len(job.Steps)-1]
}

func marks(t *testing.T, sources []Source) string {
	t.Helper()
	data, err := sources[0].Transforms.MarshalJSON()
	require.NoError(t, err)
	return strings.TrimSuffix(string(data), "[]")
}

func runStep(run string) string {
	return "jobs:\n  a:\n    steps:\n      - env: {BODY: \"${{ github.event.issue.body }}\", N: \"1\"}\n        run: |\n          " +
		strings.ReplaceAll(run, "\n", "\n          ") + "\n"
}

func TestTracerWrites(t *testing.T) {
	t.Parallel()
	type want struct {
		writes []string
		limit  string
	}
	tests := []struct {
		name string
		run  string
		want want
	}{
		{name: "nothing written", run: "echo $BODY"},
		{name: "a literal", run: "echo A=b >> $GITHUB_ENV", want: want{writes: []string{"GITHUB_ENV:6"}}},
		{name: "a variable with no source", run: "echo A=$N >> $GITHUB_ENV", want: want{writes: []string{"GITHUB_ENV:6"}}},
		{name: "a variable", run: "echo A=$BODY >> $GITHUB_ENV", want: want{writes: []string{"GITHUB_ENV:6 $BODY=" + body}}},
		{name: "an expression", run: "echo A=${{  " + body + " }} >> $GITHUB_PATH", want: want{writes: []string{"GITHUB_PATH:6 ${{ " + body + " }}=" + body}}},
		{name: "a variable that copies another", run: "X=$BODY\necho A=$X >> $GITHUB_ENV", want: want{writes: []string{"GITHUB_ENV:7 $X=" + body}}},
		{name: "a block", run: "{\n  echo a\n  echo $BODY\n} >> $GITHUB_ENV", want: want{writes: []string{"GITHUB_ENV:7", "GITHUB_ENV:8 $BODY=" + body}}},
		{name: "a heredoc", run: "cat <<EOF >> $GITHUB_ENV\nA=$BODY\nEOF", want: want{writes: []string{"GITHUB_ENV:6 $BODY=" + body}}},
		{name: "a quoted heredoc", run: "cat <<'EOF' >> $GITHUB_ENV\nA=$BODY ${{ github.sha }}\nEOF", want: want{writes: []string{"GITHUB_ENV:6 ${{ github.sha }}=github.sha"}}},
		{name: "single quotes", run: "echo 'A=$BODY ${{ github.sha }}' >> $GITHUB_ENV", want: want{writes: []string{"GITHUB_ENV:6 ${{ github.sha }}=github.sha"}}},
		{name: "a command in the text", run: "echo \"A=$(echo $BODY | head -1)\" >> $GITHUB_ENV", want: want{writes: []string{"GITHUB_ENV:6 $BODY=" + body}}},
		{name: "the length of a variable", run: "echo A=${#BODY} >> $GITHUB_ENV", want: want{writes: []string{"GITHUB_ENV:6"}}},
		{name: "a pipe", run: "echo $BODY | sed s/a/b/ >> $GITHUB_ENV", want: want{writes: []string{"GITHUB_ENV:6 $BODY=" + body}}},
		{name: "a pipe in a block", run: "{ echo $BODY | cat; } >> $GITHUB_ENV", want: want{writes: []string{"GITHUB_ENV:6 $BODY=" + body}}},
		{name: "tee", run: "echo $BODY | tee -a $GITHUB_ENV", want: want{writes: []string{"GITHUB_ENV:6 $BODY=" + body}}},
		{name: "sudo tee", run: "echo $BODY | sudo -E tee -a $GITHUB_ENV", want: want{writes: []string{"GITHUB_ENV:6 $BODY=" + body}}},
		{name: "sudo alone", run: "sudo -v >> $GITHUB_ENV", want: want{writes: []string{"GITHUB_ENV:6"}}},
		{name: "tee to a log", run: "echo $BODY | tee log"},
		{name: "tee to two files", run: "echo $BODY | tee $GITHUB_ENV >> $GITHUB_OUTPUT", want: want{writes: []string{"GITHUB_ENV:6 $BODY=" + body}}},
		{name: "read from a pipe", run: "echo $BODY | while read -r L; do\necho $L >> $GITHUB_ENV; done", want: want{writes: []string{"GITHUB_ENV:7 $L=" + body + `["extracted"]`}}},
		{name: "read from a string", run: "read -r L <<< \"$BODY\"\necho $L >> $GITHUB_ENV", want: want{writes: []string{"GITHUB_ENV:7 $L=" + body}}},
		{name: "encoded", run: "echo A=$(echo $BODY | base64 -w0) >> $GITHUB_ENV", want: want{writes: []string{"GITHUB_ENV:6 $BODY=" + body + `["base64"]`}}},
		{name: "encoded from a string", run: "echo A=$(base64 <<< $BODY) >> $GITHUB_ENV", want: want{writes: []string{"GITHUB_ENV:6 $BODY=" + body + `["base64"]`}}},
		{name: "decoded", run: "echo $BODY | base64 --decode >> $GITHUB_ENV", want: want{writes: []string{"GITHUB_ENV:6 $BODY=" + body}}},
		{name: "two writes on one line", run: "echo $BODY >> $GITHUB_ENV; echo $BODY ${{ github.sha }} >> $GITHUB_ENV", want: want{writes: []string{"GITHUB_ENV:6 $BODY=" + body + " ${{ github.sha }}=github.sha"}}},
		{name: "after an expression on two lines", run: "echo ${{ a.b ||\n  c.d }}\necho $BODY >> $GITHUB_ENV", want: want{writes: []string{"GITHUB_ENV:8 $BODY=" + body}}},
		{name: "a script that bash can't read", run: "if ( then\necho $BODY >> $GITHUB_ENV", want: want{writes: []string{"GITHUB_ENV:7 $BODY=" + body}}},
		{name: "encoded, to a file", run: "echo $BODY | base64 >> $GITHUB_ENV", want: want{writes: []string{"GITHUB_ENV:6 $BODY=" + body + `["base64"]`}}},
		{name: "decoded with other options", run: "echo $BODY | base64 -di >> $GITHUB_ENV", want: want{writes: []string{"GITHUB_ENV:6 $BODY=" + body}}},
		{name: "bash -c in double quotes", run: "sudo bash -ec \"echo A=$BODY >> $GITHUB_ENV\"", want: want{writes: []string{"GITHUB_ENV:6 $BODY=" + body}}},
		{name: "bash -c in single quotes", run: "echo\nbash -c 'echo a\necho A=$BODY >> $GITHUB_ENV'", want: want{writes: []string{"GITHUB_ENV:7 $BODY=" + body}}},
		{name: "bash -c that runs another", run: "bash -c \"sh -c 'echo $(echo $BODY) >> $GITHUB_ENV'\"", want: want{writes: []string{"GITHUB_ENV:6 $BODY=" + body}}},
		{name: "bash -c with no script", run: "bash -c # $GITHUB_ENV"},
		{name: "bash -c that can't be read", run: "bash -c \"if ( $GITHUB_ENV\""},
		{name: "eval", run: "eval \"echo $BODY\" \">> $GITHUB_ENV\"", want: want{writes: []string{"GITHUB_ENV:6 $BODY=" + body}}},
		{name: "a pipe to tee in a block", run: "echo $BODY | { sudo -u root tee -a $GITHUB_ENV; }", want: want{writes: []string{"GITHUB_ENV:6 $BODY=" + body}}},
		{name: "a pipe to tee in a subshell", run: "echo $BODY | (tee -a $GITHUB_ENV)", want: want{writes: []string{"GITHUB_ENV:6 $BODY=" + body}}},
		{name: "a pipe to a command that prints its own text", run: "echo $BODY | { echo a; } >> $GITHUB_ENV", want: want{writes: []string{"GITHUB_ENV:6"}}},
		{name: "tee to the same files again", run: "echo $BODY | tee $GITHUB_ENV $GITHUB_PATH $GITHUB_ENV", want: want{writes: []string{"GITHUB_ENV:6 $BODY=" + body, "GITHUB_PATH:6 $BODY=" + body}}},
		{name: "changed after the write", run: "echo $BODY >> $GITHUB_ENV\nBODY=x", want: want{writes: []string{"GITHUB_ENV:6 $BODY=" + body}}},
		{name: "changed before the write", run: "BODY=x\necho $BODY >> $GITHUB_ENV", want: want{writes: []string{"GITHUB_ENV:7"}}},
		{name: "read from a command", run: "while read -r L; do echo $L >> $GITHUB_ENV; done < <(echo $BODY)", want: want{writes: []string{"GITHUB_ENV:6 $L=" + body + `["extracted"]`}}},
		{name: "a heredoc in a script that bash can't read", run: "if ( then\ncat <<EOF >> $GITHUB_ENV\nA=$BODY\nEOF\necho $BODY >> $GITHUB_ENV", want: want{writes: []string{"GITHUB_ENV:7 $BODY=" + body, "GITHUB_ENV:10 $BODY=" + body}}},
		{name: "a heredoc with no end in a script that bash can't read", run: "if ( then\ncat <<EOF >> $GITHUB_ENV\nA=$BODY", want: want{writes: []string{"GITHUB_ENV:7"}}},
		{name: "the file as an expression", run: "echo $BODY >> ${{ github.env }}\necho $BODY >> \"${{ GitHub.Path }}\"", want: want{writes: []string{"GITHUB_ENV:6 $BODY=" + body, "GITHUB_PATH:7 $BODY=" + body}}},
		{name: "tests in a block", run: "{\nif [ -n \"$BODY\" ]; then echo A=1; fi\nif echo \"$BODY\" | grep -q x; then echo B=1; fi\n} >> $GITHUB_ENV", want: want{writes: []string{"GITHUB_ENV:7", "GITHUB_ENV:8"}}},
		{name: "with its line breaks replaced", run: "echo \"A=${BODY//$'\\n'/ }\" >> $GITHUB_ENV", want: want{writes: []string{"GITHUB_ENV:6 $BODY=" + body + `["replaced","one_line"]`}}},
		{name: "with other characters replaced", run: "echo \"A=${BODY/x/y}\" >> $GITHUB_ENV", want: want{writes: []string{"GITHUB_ENV:6 $BODY=" + body + `["replaced"]`}}},
		{name: "only tested", run: "echo \"A=${BODY:+set}${!BODY}\" >> $GITHUB_ENV", want: want{writes: []string{"GITHUB_ENV:6"}}},
		{name: "between random delimiters", run: "D=$(openssl rand -hex 8)\n{\n  echo \"A<<$D\"\n  echo \"$BODY\"\n  jq . <<< \"$BODY\"\n  echo \"$D\"\n} >> $GITHUB_ENV\necho \"$BODY\" >> $GITHUB_ENV", want: want{writes: []string{"GITHUB_ENV:8", "GITHUB_ENV:9 $BODY=" + body + `["randomly_delimited"]`, "GITHUB_ENV:10 $BODY=" + body + `["randomly_delimited"]`, "GITHUB_ENV:11", "GITHUB_ENV:13 $BODY=" + body}}},
		{name: "between delimiters read from a random number", run: "read -r D < <(echo $RANDOM)\n{\n  echo \"A<<$D\"\n  echo \"$BODY\"\n  jq . <<< \"$BODY\"\n  echo \"$D\"\n} >> $GITHUB_ENV\necho \"$BODY\" >> $GITHUB_ENV", want: want{writes: []string{"GITHUB_ENV:8", "GITHUB_ENV:9 $BODY=" + body + `["randomly_delimited"]`, "GITHUB_ENV:10 $BODY=" + body + `["randomly_delimited"]`, "GITHUB_ENV:11", "GITHUB_ENV:13 $BODY=" + body}}},
		{name: "between random delimiters, in a heredoc", run: "D=$RANDOM\ncat <<EOF >> $GITHUB_ENV\nA<<$D\n$BODY\n$D\nEOF", want: want{writes: []string{"GITHUB_ENV:7 $BODY=" + body + `["randomly_delimited"]`}}},
		{name: "between fixed delimiters", run: "D=EOF\necho \"A<<$D\" >> $GITHUB_ENV\necho \"$BODY\" >> $GITHUB_ENV", want: want{writes: []string{"GITHUB_ENV:7", "GITHUB_ENV:8 $BODY=" + body}}},
		{name: "a script that is too complex", run: "echo $BODY" + strings.Repeat(" | tee $GITHUB_ENV", 2000), want: want{writes: []string{"GITHUB_ENV:6 $BODY=" + body}, limit: "the script is too complex to follow"}},
		{name: "a script that is too long", run: "echo $BODY >> $GITHUB_ENV #" + strings.Repeat("a", maxScriptLen), want: want{limit: "the script is longer than 64 KB"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tracer, job, step := lastStep(t, runStep(tt.run))
			writes, limit := tracer.Writes(job, step)
			got := want{limit: limit}
			for _, w := range writes {
				text := []string{fmt.Sprintf("%s:%d", w.File, w.Line)}
				for _, v := range w.Values {
					assert.Equal(t, strings.HasPrefix(v.Text, "${{"), v.Inlined)
					text = append(text, v.Text+"="+strings.Join(refsOf(v.Sources), ",")+marks(t, v.Sources))
				}
				got.writes = append(got.writes, strings.Join(text, " "))
			}
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestTracerExhausted(t *testing.T) {
	t.Parallel()
	type want struct {
		limit string
	}
	tests := []struct {
		name string
		work int
		want want
	}{
		{name: "within the budget", work: maxWork - 10_000},
		{name: "spent before the script", work: maxWork + 1, want: want{limit: "the file has too many values to follow"}},
		{name: "spent before the expression", work: maxWork - 5, want: want{limit: "the file has too many values to follow"}},
		{name: "spent at the values of a write", work: maxWork - returnedWork - 60, want: want{limit: "the file has too many values to follow"}},
		{name: "spent in the expression", work: maxWork - returnedWork - 20, want: want{limit: "the file has too many values to follow"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tracer, job, step := lastStep(t, runStep("echo ${{ a.b }} ${{ c.d }} >> $GITHUB_ENV"))
			tracer.work = tt.work
			_, limit := tracer.Expressions(job, step)
			assert.Equal(t, tt.want.limit, limit)
			_, again := tracer.Writes(job, step)
			assert.Equal(t, tt.want.limit, again)
		})
	}
}
