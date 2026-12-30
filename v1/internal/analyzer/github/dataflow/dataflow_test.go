package dataflow

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
)

const head = "github.event.workflow_run.head_sha"

func traceLastStep(t *testing.T, yaml string) (sources []Source, limit string) {
	t.Helper()
	w, err := model.Parse("ci.yml", []byte(yaml))
	require.NoError(t, err)
	job := w.Jobs[len(w.Jobs)-1]
	step := job.Steps[len(job.Steps)-1]
	return New(w).Sources(step.With["ref"].Value, job, step)
}

func sourcesOfLastStep(t *testing.T, yaml string) []Source {
	t.Helper()
	sources, limit := traceLastStep(t, yaml)
	assert.Empty(t, limit)
	return sources
}

func refsOf(sources []Source) []string {
	var out []string
	for _, s := range sources {
		out = append(out, s.Ref)
	}
	return slices.Compact(out)
}

func TestTracerSources(t *testing.T) {
	t.Parallel()
	const checkout = "\n  test:\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ needs.a.outputs.sha }}\n"
	const output = "jobs:\n  ctx:\n    outputs: {sha: \"${{ github.event.workflow_run.head_sha }}\"}\n"
	useEnv := func(workflow, job, step string) string {
		return workflow + output + "  test:\n" + job + "    steps:\n      - uses: actions/checkout@v4\n" + step + "        with:\n          ref: ${{ env.ref }}\n"
	}
	type want struct {
		refs []string
	}
	tests := []struct {
		name string
		yaml string
		want want
	}{
		{name: "read directly", yaml: "jobs:" + strings.Replace(checkout, "needs.a.outputs.sha", "github.sha || github.head_ref", 1), want: want{refs: []string{"github.head_ref", "github.sha"}}},
		{name: "no expression", yaml: "jobs:" + strings.Replace(checkout, "${{ needs.a.outputs.sha }}", "main", 1)},
		{name: "output of an action", yaml: "jobs:\n  a:\n    outputs:\n      sha: ${{ steps.s.outputs.sha }}\n    steps:\n      - id: s\n        uses: actions/github-script@v8" + checkout, want: want{refs: []string{"steps.s.outputs.sha"}}},
		{name: "output of a step that isn't there", yaml: "jobs:\n  a:\n    outputs:\n      sha: ${{ steps.s.outputs.sha }}" + checkout, want: want{refs: []string{"steps.s.outputs.sha"}}},
		{name: "output of a called workflow", yaml: "jobs:\n  a:\n    uses: ./.github/workflows/ctx.yml" + checkout, want: want{refs: []string{"needs.a.outputs.sha"}}},
		{name: "output of a job that isn't there", yaml: "jobs:" + checkout, want: want{refs: []string{"needs.a.outputs.sha"}}},
		{name: "two jobs that read each other", yaml: "jobs:\n  a:\n    outputs:\n      sha: ${{ needs.b.outputs.sha }}\n  b:\n    outputs:\n      sha: ${{ needs.a.outputs.sha }}" + checkout},
		{name: "job env that holds an output", yaml: useEnv("", "    env: {REF: \"${{ needs.ctx.outputs.sha }}\"}\n", ""), want: want{refs: []string{head}}},
		{name: "step env that holds an output", yaml: useEnv("", "", "        env: {REF: \"${{ needs.ctx.outputs.sha }}\"}\n"), want: want{refs: []string{head}}},
		{name: "workflow env", yaml: useEnv("env: {REF: \"${{ github.head_ref }}\"}\n", "", ""), want: want{refs: []string{"github.head_ref"}}},
		{name: "step env that hides the job's", yaml: useEnv("", "    env: {REF: \"${{ needs.ctx.outputs.sha }}\"}\n", "        env: {REF: \"${{ github.sha }}\"}\n"), want: want{refs: []string{"github.sha"}}},
		{name: "step env that reads the job's", yaml: useEnv("", "    env: {REF: \"${{ needs.ctx.outputs.sha }}\"}\n", "        env: {REF: \"${{ env.REF }}\"}\n"), want: want{refs: []string{head}}},
		{name: "one name in three envs", yaml: useEnv("env: {REF: \"${{ github.head_ref }}\"}\n", "    env: {REF: \"${{ env.REF }}\"}\n", "        env: {REF: \"${{ env.REF }}\"}\n"), want: want{refs: []string{"github.head_ref"}}},
		{name: "env that holds text", yaml: useEnv("", "    env: {REF: main}\n", "")},
		{name: "env set nowhere", yaml: useEnv("", "", ""), want: want{refs: []string{"env.ref"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.refs, refsOf(sourcesOfLastStep(t, tt.yaml)))
		})
	}
}

func TestTracerSourcesScript(t *testing.T) {
	t.Parallel()
	type want struct {
		refs []string
	}
	tests := []struct {
		name string
		env  string
		run  string
		want want
	}{
		{name: "variable", env: "${{ " + head + " }}", run: `echo "sha=$SHA" >> "$GITHUB_OUTPUT"`, want: want{refs: []string{head}}},
		{name: "braced variable, unquoted", env: "${{ " + head + " }}", run: `echo sha=${SHA} >> $GITHUB_OUTPUT`, want: want{refs: []string{head}}},
		{name: "expression in the script", run: `echo "sha=${{ ` + head + ` || github.sha }}" >> "$GITHUB_OUTPUT"`, want: want{refs: []string{head, "github.sha"}}},
		{name: "printf", env: "${{ " + head + " }}", run: `printf 'sha=%s\n' "$SHA" >> "$GITHUB_OUTPUT"`, want: want{refs: []string{head}}},
		{name: "grouped writes", env: "${{ " + head + " }}", run: "{\n  echo \"other=1\"\n  echo \"sha=$SHA\"\n} >> \"$GITHUB_OUTPUT\"", want: want{refs: []string{head}}},
		{name: "heredoc", env: "${{ " + head + " }}", run: "cat <<EOF >> \"$GITHUB_OUTPUT\"\nsha=$SHA\nEOF", want: want{refs: []string{head}}},
		{name: "each branch of a script", env: "${{ " + head + " }}", run: "if x; then echo \"sha=$SHA\" >> $GITHUB_OUTPUT\nelse echo \"sha=${{ github.sha }}\" >> $GITHUB_OUTPUT\nfi", want: want{refs: []string{head, "github.sha"}}},
		{name: "literal", env: "${{ " + head + " }}", run: `echo "sha=main" >> "$GITHUB_OUTPUT"`},
		{name: "another output's name ends the same", env: "${{ " + head + " }}", run: `echo "head_sha=$SHA" >> "$GITHUB_OUTPUT"`, want: want{refs: []string{"steps.ctx.outputs.sha"}}},
		{name: "written to GITHUB_ENV", env: "${{ " + head + " }}", run: "echo \"sha=$SHA\" >> \"$GITHUB_ENV\"\necho \"x=1\" >> \"$GITHUB_OUTPUT\"", want: want{refs: []string{"steps.ctx.outputs.sha"}}},
		{name: "command substitution", env: "${{ " + head + " }}", run: `echo "sha=$(git rev-parse HEAD)" >> "$GITHUB_OUTPUT"`},
		{name: "reassigned variable", env: "${{ " + head + " }}", run: "SHA=$(git rev-parse HEAD)\necho \"sha=$SHA\" >> \"$GITHUB_OUTPUT\""},
		{name: "variable the script sets", run: "sha=\"${{ github.sha }}\"\nif x; then\n  sha=\"${{ " + head + " }}\"\nfi\necho \"sha=$sha\" >> \"$GITHUB_OUTPUT\"", want: want{refs: []string{head, "github.sha"}}},
		{name: "variable set from another", env: "${{ " + head + " }}", run: "REF=$SHA; echo \"sha=$REF\" >> \"$GITHUB_OUTPUT\"", want: want{refs: []string{head}}},
		{name: "variable set from itself", env: "${{ " + head + " }}", run: "SHA=${SHA:0:7}\necho \"sha=$SHA\" >> $GITHUB_OUTPUT", want: want{refs: []string{head}}},
		{name: "variable given a default", env: "${{ " + head + " }}", run: "SHA=${SHA:-main}\necho \"sha=$SHA\" >> $GITHUB_OUTPUT", want: want{refs: []string{head}}},
		{name: "variable set in a branch", env: "${{ " + head + " }}", run: "if x; then\n  SHA=main\nfi\necho \"sha=$SHA\" >> $GITHUB_OUTPUT", want: want{refs: []string{head}}},
		{name: "variable always replaced", env: "${{ " + head + " }}", run: "SHA=main\necho \"sha=$SHA\" >> $GITHUB_OUTPUT"},
		{name: "variable set in a case", env: "${{ " + head + " }}", run: "case \"$X\" in a) SHA=main ;; esac\necho \"sha=$SHA\" >> $GITHUB_OUTPUT", want: want{refs: []string{head}}},
		{name: "variable set in a for loop", env: "${{ " + head + " }}", run: "for v in $X; do SHA=main; done\necho \"sha=$SHA\" >> $GITHUB_OUTPUT", want: want{refs: []string{head}}},
		{name: "variable set by a for loop", env: "${{ " + head + " }}", run: "for SHA in main; do x; done\necho \"sha=$SHA\" >> $GITHUB_OUTPUT", want: want{refs: []string{head}}},
		{name: "variable set in a while loop", env: "${{ " + head + " }}", run: "while x; do SHA=main; done\necho \"sha=$SHA\" >> $GITHUB_OUTPUT", want: want{refs: []string{head}}},
		{name: "variable set in a subshell", env: "${{ " + head + " }}", run: "( SHA=main )\necho \"sha=$SHA\" >> $GITHUB_OUTPUT", want: want{refs: []string{head}}},
		{name: "variable set in a function", env: "${{ " + head + " }}", run: "f() { SHA=main; }\necho \"sha=$SHA\" >> $GITHUB_OUTPUT", want: want{refs: []string{head}}},
		{name: "variable set after &&", env: "${{ " + head + " }}", run: "x && SHA=main\necho \"sha=$SHA\" >> $GITHUB_OUTPUT", want: want{refs: []string{head}}},
		{name: "variable set after ||", env: "${{ " + head + " }}", run: "x || SHA=main\necho \"sha=$SHA\" >> $GITHUB_OUTPUT", want: want{refs: []string{head}}},
		{name: "variable set in a pipeline", env: "${{ " + head + " }}", run: "x | SHA=main\necho \"sha=$SHA\" >> $GITHUB_OUTPUT", want: want{refs: []string{head}}},
		{name: "both branches on one line", env: "${{ " + head + " }}", run: "if x; then s=$JOB_SHA; else s=$SHA; fi\necho \"sha=$s\" >> $GITHUB_OUTPUT", want: want{refs: []string{"github.event.workflow_run.head_branch", head}}},
		{name: "printf of two outputs, the first", env: "${{ " + head + " }}", run: "printf 'sha=%s\\nhead=%s\\n' \"$JOB_SHA\" \"$SHA\" >> $GITHUB_OUTPUT", want: want{refs: []string{"github.event.workflow_run.head_branch"}}},
		{name: "printf of two outputs, the second", env: "${{ " + head + " }}", run: "printf 'head=%s\\nsha=%s\\n' \"$JOB_SHA\" \"$SHA\" >> $GITHUB_OUTPUT", want: want{refs: []string{head}}},
		{name: "printf repeating its format", env: "${{ " + head + " }}", run: "printf 'sha=%s\\n' \"$JOB_SHA\" \"$SHA\" >> $GITHUB_OUTPUT", want: want{refs: []string{"github.event.workflow_run.head_branch", head}}},
		{name: "printf after --", env: "${{ " + head + " }}", run: "printf -- 'sha=%s\\n' \"$SHA\" >> $GITHUB_OUTPUT", want: want{refs: []string{head}}},
		{name: "echo -e of two outputs", env: "${{ " + head + " }}", run: "echo -e \"head=$JOB_SHA\\nsha=$SHA\" >> $GITHUB_OUTPUT", want: want{refs: []string{head}}},
		{name: "log line", env: "${{ " + head + " }}", run: "echo \"head sha=$SHA\"\necho \"sha=$SHA\"\necho \"sha=$JOB_SHA\" >> $GITHUB_OUTPUT", want: want{refs: []string{"github.event.workflow_run.head_branch"}}},
		{name: "comment", env: "${{ " + head + " }}", run: "# echo \"sha=$SHA\" >> $GITHUB_OUTPUT\necho \"sha=$JOB_SHA\" >> $GITHUB_OUTPUT", want: want{refs: []string{"github.event.workflow_run.head_branch"}}},
		{name: "variable in a command substitution", env: "${{ " + head + " }}", run: "echo \"sha=$(git merge-base $SHA main)\" >> $GITHUB_OUTPUT"},
		{name: "tee", env: "${{ " + head + " }}", run: "echo \"sha=$SHA\" | tee -a \"$GITHUB_OUTPUT\"", want: want{refs: []string{head}}},
		{name: "file alone", env: "${{ " + head + " }}", run: "cat f >> $GITHUB_OUTPUT", want: want{refs: []string{"steps.ctx.outputs.sha"}}},
		{name: "file or variable", env: "${{ " + head + " }}", run: "if x; then cat f >> $GITHUB_OUTPUT; else echo \"sha=$SHA\" >> $GITHUB_OUTPUT; fi", want: want{refs: []string{head}}},
		{name: "file read by redirection or variable", env: "${{ " + head + " }}", run: "cat < f >> $GITHUB_OUTPUT\necho \"sha=$SHA\" >> $GITHUB_OUTPUT", want: want{refs: []string{head}}},
		{name: "command or variable", env: "${{ " + head + " }}", run: "x >> $GITHUB_OUTPUT\necho \"sha=$SHA\" >> $GITHUB_OUTPUT", want: want{refs: []string{head}}},
		{name: "file in a delimiter block", env: "${{ " + head + " }}", run: "echo \"sha<<EOF\" >> $GITHUB_OUTPUT\ncat f >> $GITHUB_OUTPUT\necho EOF >> $GITHUB_OUTPUT"},
		{name: "heredoc after a file", env: "${{ " + head + " }}", run: "cat f - <<EOF >> $GITHUB_OUTPUT\nsha=$SHA\nEOF", want: want{refs: []string{head}}},
		{name: "heredoc given as -", env: "${{ " + head + " }}", run: "cat - <<EOF >> $GITHUB_OUTPUT\nsha=$SHA\nEOF", want: want{refs: []string{head}}},
		{name: "delimiter block", env: "${{ " + head + " }}", run: "{\n  echo \"sha<<EOF\"\n  echo \"$SHA\"\n  echo EOF\n  echo \"other=$JOB_SHA\"\n} >> $GITHUB_OUTPUT", want: want{refs: []string{head}}},
		{name: "variable of the runner", env: "${{ " + head + " }}", run: "echo \"sha=$GITHUB_HEAD_REF\" >> $GITHUB_OUTPUT", want: want{refs: []string{"github.head_ref"}}},
		{name: "other case", env: "${{ " + head + " }}", run: "echo \"SHA=$SHA\" >> $GITHUB_OUTPUT", want: want{refs: []string{head}}},
		{name: "expression in a command substitution", run: "echo \"sha=$(git merge-base ${{ " + head + " }} main)\" >> $GITHUB_OUTPUT"},
		{name: "env read from the same name one level up", env: "${{ env.SHA }}", run: "echo \"sha=$SHA\" >> $GITHUB_OUTPUT", want: want{refs: []string{"github.event.workflow_run.head_commit.id"}}},
		{name: "here-string is no heredoc", env: "${{ " + head + " }}", run: "sha=$SHA\ncat <<< x\necho \"sha=main\" >> \"$GITHUB_OUTPUT\""},
		{name: "unknown variable", run: `echo "sha=$OTHER" >> "$GITHUB_OUTPUT"`},
		{name: "job variable", run: `echo "sha=$JOB_SHA" >> "$GITHUB_OUTPUT"`, want: want{refs: []string{"github.event.workflow_run.head_branch"}}},
		{name: "workflow variable", run: `echo "sha=$WF_SHA" >> "$GITHUB_OUTPUT"`, want: want{refs: []string{"github.head_ref"}}},
		{name: "variable read from the env context", env: "${{ env.JOB_SHA }}", run: `echo "sha=$SHA" >> "$GITHUB_OUTPUT"`, want: want{refs: []string{"github.event.workflow_run.head_branch"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			yaml := "env:\n  SHA: ${{ github.event.workflow_run.head_commit.id }}\n  WF_SHA: ${{ github.head_ref }}\njobs:\n  ctx:\n" +
				"    env:\n      JOB_SHA: ${{ github.event.workflow_run.head_branch }}\n    outputs:\n      sha: ${{ steps.ctx.outputs.sha }}\n" +
				"    steps:\n      - id: ctx\n        env:\n          SHA: \"" + tt.env + "\"\n        run: |\n          " +
				strings.ReplaceAll(tt.run, "\n", "\n          ") +
				"\n  test:\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ needs.CTX.outputs.Sha }}\n"
			assert.Equal(t, tt.want.refs, refsOf(sourcesOfLastStep(t, yaml)))
		})
	}
}

func TestTracerSourcesConditions(t *testing.T) {
	t.Parallel()
	type want struct {
		sources []Source
	}
	tests := []struct {
		name string
		yaml string
		want want
	}{
		{
			name: "of the jobs and the step gone through",
			yaml: `jobs:
  first:
    if: job-first
    outputs:
      sha: ${{ steps.w.outputs.sha }}
    steps:
      - id: w
        if: step-w
        run: echo "sha=${{ github.head_ref }}" >> "$GITHUB_OUTPUT"
      - if: step-other
        run: echo done
  second:
    if: job-second
    outputs:
      sha: ${{ needs.first.outputs.sha || github.sha }}
  test:
    if: job-test
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ needs.second.outputs.sha }}
`,
			want: want{sources: []Source{
				{Ref: "github.head_ref", Conditions: []string{"job-second", "job-first", "step-w"}},
				{Ref: "github.sha", Conditions: []string{"job-second"}},
			}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.sources, sourcesOfLastStep(t, tt.yaml))
		})
	}
}

func TestTracerSourcesBounded(t *testing.T) {
	t.Parallel()
	const checkout = "  test:\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ %s }}\n"
	var variables, jobs strings.Builder
	variables.WriteString("          V0=${{ " + head + " }}\n")
	jobs.WriteString("  j0:\n    outputs: {a: \"${{ " + head + " }}\", b: \"${{ " + head + " }}\"}\n")
	for i := 1; i <= 200; i++ {
		fmt.Fprintf(&variables, "          V%d=\"$V%d$V%d\"\n", i, i-1, i-1)
		fmt.Fprintf(&jobs, "  j%d:\n    outputs: {a: \"${{ steps.a.outputs.v }}\", b: \"${{ steps.b.outputs.v }}\"}\n    steps:\n", i)
		for _, id := range []string{"a", "b"} {
			fmt.Fprintf(&jobs, "      - {id: %s, if: %s%d, run: 'echo \"v=${{ needs.j%d.outputs.a }}${{ needs.j%d.outputs.b }}\" >> $GITHUB_OUTPUT'}\n", id, id, i, i-1, i-1)
		}
	}
	var chain, many strings.Builder
	chain.WriteString("jobs:\n  j0:\n    outputs: {x: \"${{ " + head + " }}\"}\n")
	for i := 1; i <= 2000; i++ {
		fmt.Fprintf(&chain, "  j%d:\n    if: c%d\n    outputs: {x: \"${{ needs.j%d.outputs.x }}\"}\n", i, i, i-1)
	}
	for i := range 4000 {
		fmt.Fprintf(&many, "${{ a%04d }}", i)
	}
	script := func(env, run string) string {
		return env + "jobs:\n  a:\n    outputs:\n      sha: ${{ steps.s.outputs.sha }}\n    steps:\n      - id: s\n        run: |\n" +
			run + fmt.Sprintf(checkout, "needs.a.outputs.sha")
	}
	type want struct {
		refs  []string
		count int
		limit string
	}
	tests := []struct {
		name string
		yaml string
		want want
	}{
		{name: "a long chain of jobs, each under a condition", yaml: chain.String() + fmt.Sprintf(checkout, "needs.j2000.outputs.x"), want: want{refs: []string{head}}},
		{
			name: "a value with many references, read many times",
			yaml: script("env: {A: \""+many.String()+"\"}\n",
				strings.Repeat("          A=$A\n", 4000)+"          echo \"sha=$A-${{ github.sha }}\" >> $GITHUB_OUTPUT\n"),
			want: want{count: maxSources, limit: "it can take more than 256 values"},
		},
		{
			name: "printf that repeats a long format",
			yaml: script("", "          echo sha=${{ github.sha }} >> $GITHUB_OUTPUT\n"+
				"          printf \""+strings.Repeat("$a", 6000)+"%s\""+strings.Repeat(" b", 8000)+" >> $GITHUB_OUTPUT\n"),
			want: want{refs: []string{"github.sha"}, limit: "the script of step s writes too much to $GITHUB_OUTPUT"},
		},
		{
			name: "a script that is too long",
			yaml: script("", "          echo sha=${{ github.sha }} >> $GITHUB_OUTPUT\n          # "+strings.Repeat("a", maxScriptLen)+"\n"),
			want: want{refs: []string{"steps.s.outputs.sha"}, limit: "the script of step s is longer than 64 KB"},
		},
		{
			name: "an expression nested too deep",
			yaml: script("", "          echo sha=${{ github.sha || "+strings.Repeat("(", 100)+"github.head_ref"+strings.Repeat(")", 100)+" }} >> $GITHUB_OUTPUT\n"),
			want: want{refs: []string{"github.sha"}, limit: "an expression is nested more than 64 levels deep"},
		},
		{
			name: "variables that each repeat the one before",
			yaml: "jobs:\n  a:\n    outputs:\n      sha: ${{ steps.s.outputs.sha }}\n    steps:\n      - id: s\n        run: |\n" +
				variables.String() + "          echo \"sha=$V200\" >> $GITHUB_OUTPUT\n" + fmt.Sprintf(checkout, "needs.a.outputs.sha"),
			want: want{refs: []string{head}},
		},
		{name: "jobs that each read the one before twice", yaml: "jobs:\n" + jobs.String() + fmt.Sprintf(checkout, "needs.j200.outputs.a"), want: want{refs: []string{head}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			sources, limit := traceLastStep(t, tt.yaml)
			got := refsOf(sources)
			assert.Equal(t, tt.want.limit, limit)
			if tt.want.count > 0 {
				assert.Len(t, got, tt.want.count)
				return
			}
			assert.Equal(t, tt.want.refs, got)
		})
	}
}
