package github

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/getplumber/plumber/internal/ir"
)

// TestRefSources reads the sources of the checkout of job test, whose ref
// is needs.ctx.outputs.sha, for each way job ctx sets that output.
func TestRefSources(t *testing.T) {
	const head = "github.event.workflow_run.head_sha"
	cases := []struct {
		name string
		// env is the ctx step's SHA variable, run its script.
		env, run string
		want     []string
	}{
		{"variable", "${{ " + head + " }}", `echo "sha=$SHA" >> "$GITHUB_OUTPUT"`, []string{head}},
		{"braced variable, unquoted", "${{ " + head + " }}", `echo sha=${SHA} >> $GITHUB_OUTPUT`, []string{head}},
		{"expression in the script", "", `echo "sha=${{ ` + head + ` || github.sha }}" >> "$GITHUB_OUTPUT"`, []string{head, "github.sha"}},
		{"printf", "${{ " + head + " }}", `printf 'sha=%s\n' "$SHA" >> "$GITHUB_OUTPUT"`, []string{head}},
		{"grouped writes", "${{ " + head + " }}", "{\n  echo \"other=1\"\n  echo \"sha=$SHA\"\n} >> \"$GITHUB_OUTPUT\"", []string{head}},
		{"heredoc", "${{ " + head + " }}", "cat <<EOF >> \"$GITHUB_OUTPUT\"\nsha=$SHA\nEOF", []string{head}},
		{"each branch of a script", "${{ " + head + " }}", "if x; then echo \"sha=$SHA\" >> $GITHUB_OUTPUT\nelse echo \"sha=${{ github.sha }}\" >> $GITHUB_OUTPUT\nfi", []string{head, "github.sha"}},
		{"literal", "${{ " + head + " }}", `echo "sha=main" >> "$GITHUB_OUTPUT"`, nil},
		{"another output's name ends the same", "${{ " + head + " }}", `echo "head_sha=$SHA" >> "$GITHUB_OUTPUT"`, []string{"steps.ctx.outputs.sha"}},
		{"written to GITHUB_ENV", "${{ " + head + " }}", "echo \"sha=$SHA\" >> \"$GITHUB_ENV\"\necho \"x=1\" >> \"$GITHUB_OUTPUT\"", []string{"steps.ctx.outputs.sha"}},
		{"command substitution", "${{ " + head + " }}", `echo "sha=$(git rev-parse HEAD)" >> "$GITHUB_OUTPUT"`, []string{ir.UnresolvedSource}},
		{"reassigned variable", "${{ " + head + " }}", "SHA=$(git rev-parse HEAD)\necho \"sha=$SHA\" >> \"$GITHUB_OUTPUT\"", []string{ir.UnresolvedSource}},
		{"variable the script sets", "", "sha=\"${{ github.sha }}\"\nif x; then\n  sha=\"${{ " + head + " }}\"\nfi\necho \"sha=$sha\" >> \"$GITHUB_OUTPUT\"", []string{head, "github.sha"}},
		{"variable set from another", "${{ " + head + " }}", "REF=$SHA; echo \"sha=$REF\" >> \"$GITHUB_OUTPUT\"", []string{head}},
		{"variable set from itself", "${{ " + head + " }}", "SHA=${SHA:0:7}\necho \"sha=$SHA\" >> $GITHUB_OUTPUT", []string{head}},
		{"variable given a default", "${{ " + head + " }}", "SHA=${SHA:-main}\necho \"sha=$SHA\" >> $GITHUB_OUTPUT", []string{head}},
		{"variable set in a branch", "${{ " + head + " }}", "if x; then\n  SHA=main\nfi\necho \"sha=$SHA\" >> $GITHUB_OUTPUT", []string{head}},
		{"variable always replaced", "${{ " + head + " }}", "SHA=main\necho \"sha=$SHA\" >> $GITHUB_OUTPUT", nil},
		{"variable set in a case", "${{ " + head + " }}", "case \"$X\" in a) SHA=main ;; esac\necho \"sha=$SHA\" >> $GITHUB_OUTPUT", []string{head}},
		{"variable set in a for loop", "${{ " + head + " }}", "for v in $X; do SHA=main; done\necho \"sha=$SHA\" >> $GITHUB_OUTPUT", []string{head}},
		{"variable set by a for loop", "${{ " + head + " }}", "for SHA in main; do x; done\necho \"sha=$SHA\" >> $GITHUB_OUTPUT", []string{head}},
		{"variable set in a while loop", "${{ " + head + " }}", "while x; do SHA=main; done\necho \"sha=$SHA\" >> $GITHUB_OUTPUT", []string{head}},
		{"variable set in a subshell", "${{ " + head + " }}", "( SHA=main )\necho \"sha=$SHA\" >> $GITHUB_OUTPUT", []string{head}},
		{"variable set in a function", "${{ " + head + " }}", "f() { SHA=main; }\necho \"sha=$SHA\" >> $GITHUB_OUTPUT", []string{head}},
		{"variable set after &&", "${{ " + head + " }}", "x && SHA=main\necho \"sha=$SHA\" >> $GITHUB_OUTPUT", []string{head}},
		{"variable set after ||", "${{ " + head + " }}", "x || SHA=main\necho \"sha=$SHA\" >> $GITHUB_OUTPUT", []string{head}},
		{"variable set in a pipeline", "${{ " + head + " }}", "x | SHA=main\necho \"sha=$SHA\" >> $GITHUB_OUTPUT", []string{head}},
		{"both branches on one line", "${{ " + head + " }}", "if x; then s=$JOB_SHA; else s=$SHA; fi\necho \"sha=$s\" >> $GITHUB_OUTPUT", []string{"github.event.workflow_run.head_branch", head}},
		{"printf of two outputs, the first", "${{ " + head + " }}", "printf 'sha=%s\\nhead=%s\\n' \"$JOB_SHA\" \"$SHA\" >> $GITHUB_OUTPUT", []string{"github.event.workflow_run.head_branch"}},
		{"printf of two outputs, the second", "${{ " + head + " }}", "printf 'head=%s\\nsha=%s\\n' \"$JOB_SHA\" \"$SHA\" >> $GITHUB_OUTPUT", []string{head}},
		{"printf repeating its format", "${{ " + head + " }}", "printf 'sha=%s\\n' \"$JOB_SHA\" \"$SHA\" >> $GITHUB_OUTPUT", []string{"github.event.workflow_run.head_branch", head}},
		{"printf after --", "${{ " + head + " }}", "printf -- 'sha=%s\\n' \"$SHA\" >> $GITHUB_OUTPUT", []string{head}},
		{"echo -e of two outputs", "${{ " + head + " }}", "echo -e \"head=$JOB_SHA\\nsha=$SHA\" >> $GITHUB_OUTPUT", []string{head}},
		{"log line", "${{ " + head + " }}", "echo \"head sha=$SHA\"\necho \"sha=$SHA\"\necho \"sha=$JOB_SHA\" >> $GITHUB_OUTPUT", []string{"github.event.workflow_run.head_branch"}},
		{"comment", "${{ " + head + " }}", "# echo \"sha=$SHA\" >> $GITHUB_OUTPUT\necho \"sha=$JOB_SHA\" >> $GITHUB_OUTPUT", []string{"github.event.workflow_run.head_branch"}},
		{"variable in a command substitution", "${{ " + head + " }}", "echo \"sha=$(git merge-base $SHA main)\" >> $GITHUB_OUTPUT", []string{ir.UnresolvedSource}},
		{"tee", "${{ " + head + " }}", "echo \"sha=$SHA\" | tee -a \"$GITHUB_OUTPUT\"", []string{head}},
		{"file alone", "${{ " + head + " }}", "cat f >> $GITHUB_OUTPUT", []string{"steps.ctx.outputs.sha"}},
		{"file or variable", "${{ " + head + " }}", "if x; then cat f >> $GITHUB_OUTPUT; else echo \"sha=$SHA\" >> $GITHUB_OUTPUT; fi", []string{head, ir.UnresolvedSource}},
		{"file read by redirection or variable", "${{ " + head + " }}", "cat < f >> $GITHUB_OUTPUT\necho \"sha=$SHA\" >> $GITHUB_OUTPUT", []string{head, ir.UnresolvedSource}},
		{"command or variable", "${{ " + head + " }}", "x >> $GITHUB_OUTPUT\necho \"sha=$SHA\" >> $GITHUB_OUTPUT", []string{head, ir.UnresolvedSource}},
		{"file in a delimiter block", "${{ " + head + " }}", "echo \"sha<<EOF\" >> $GITHUB_OUTPUT\ncat f >> $GITHUB_OUTPUT\necho EOF >> $GITHUB_OUTPUT", []string{ir.UnresolvedSource}},
		{"heredoc after a file", "${{ " + head + " }}", "cat f - <<EOF >> $GITHUB_OUTPUT\nsha=$SHA\nEOF", []string{head, ir.UnresolvedSource}},
		{"heredoc given as -", "${{ " + head + " }}", "cat - <<EOF >> $GITHUB_OUTPUT\nsha=$SHA\nEOF", []string{head}},
		{"delimiter block", "${{ " + head + " }}", "{\n  echo \"sha<<EOF\"\n  echo \"$SHA\"\n  echo EOF\n  echo \"other=$JOB_SHA\"\n} >> $GITHUB_OUTPUT", []string{head}},
		{"variable of the runner", "${{ " + head + " }}", "echo \"sha=$GITHUB_HEAD_REF\" >> $GITHUB_OUTPUT", []string{"github.head_ref"}},
		{"other case", "${{ " + head + " }}", "echo \"SHA=$SHA\" >> $GITHUB_OUTPUT", []string{head}},
		{"expression in a command substitution", "", "echo \"sha=$(git merge-base ${{ " + head + " }} main)\" >> $GITHUB_OUTPUT", []string{ir.UnresolvedSource}},
		{"env read from the same name one level up", "${{ env.SHA }}", "echo \"sha=$SHA\" >> $GITHUB_OUTPUT", []string{"github.event.workflow_run.head_commit.id"}},
		{"here-string is no heredoc", "${{ " + head + " }}", "sha=$SHA\ncat <<< x\necho \"sha=main\" >> \"$GITHUB_OUTPUT\"", nil},
		{"unknown variable", "", `echo "sha=$OTHER" >> "$GITHUB_OUTPUT"`, []string{ir.UnresolvedSource}},
		{"job variable", "", `echo "sha=$JOB_SHA" >> "$GITHUB_OUTPUT"`, []string{"github.event.workflow_run.head_branch"}},
		{"workflow variable", "", `echo "sha=$WF_SHA" >> "$GITHUB_OUTPUT"`, []string{"github.head_ref"}},
		{"variable read from the env context", "${{ env.JOB_SHA }}", `echo "sha=$SHA" >> "$GITHUB_OUTPUT"`, []string{"github.event.workflow_run.head_branch"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			workflow := `on: workflow_run
env:
  WF_SHA: ${{ github.head_ref }}
  SHA: ${{ github.event.workflow_run.head_commit.id }}
jobs:
  ctx:
    runs-on: ubuntu-latest
    env:
      JOB_SHA: ${{ github.event.workflow_run.head_branch }}
    outputs:
      sha: ${{ steps.ctx.outputs.sha }}
    steps:
      - id: ctx
        env:
          SHA: "` + c.env + `"
        run: |
          ` + strings.ReplaceAll(c.run, "\n", "\n          ") + `
  test:
    needs: ctx
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ needs.CTX.outputs.Sha }}
`
			if got := checkoutSources(t, workflow); !reflect.DeepEqual(got, c.want) {
				t.Errorf("RefSources = %v, want %v", got, c.want)
			}
		})
	}
}

// TestRefSourcesStops covers what the resolver leaves as written or stops
// on: an action's output, a called workflow's output, two jobs reading
// each other, and a ref that reads no output.
func TestRefSourcesStops(t *testing.T) {
	const checkout = `
  test:
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ needs.a.outputs.sha }}
`
	cases := []struct {
		name, workflow string
		want           []string
	}{
		{"action output", `on: workflow_run
jobs:
  a:
    outputs:
      sha: ${{ steps.s.outputs.sha }}
    steps:
      - id: s
        uses: actions/github-script@v8` + checkout, []string{"steps.s.outputs.sha"}},
		{"called workflow", `on: workflow_run
jobs:
  a:
    uses: ./.github/workflows/ctx.yml` + checkout, []string{"needs.a.outputs.sha"}},
		{"unknown job", "on: workflow_run\njobs:" + checkout, []string{"needs.a.outputs.sha"}},
		{"cycle", `on: workflow_run
jobs:
  a:
    outputs:
      sha: ${{ needs.b.outputs.sha }}
  b:
    outputs:
      sha: ${{ needs.a.outputs.sha }}` + checkout, []string{ir.UnresolvedSource}},
		{"no output read", `on: workflow_run
jobs:
  test:
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.workflow_run.head_sha }}
`, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := checkoutSources(t, c.workflow); !reflect.DeepEqual(got, c.want) {
				t.Errorf("RefSources = %v, want %v", got, c.want)
			}
		})
	}
}

// TestRefSourcesFromEnv covers a ref read from the env context, which a
// step sees from its own env block outwards.
func TestRefSourcesFromEnv(t *testing.T) {
	const head = "github.event.workflow_run.head_sha"
	cases := []struct {
		name string
		// workflow, job and step are the REF of each env block, "" for none.
		workflow, job, step string
		want                []string
	}{
		{"job env holds an output", "", "${{ needs.ctx.outputs.sha }}", "", []string{head}},
		{"step env holds an output", "", "", "${{ needs.ctx.outputs.sha }}", []string{head}},
		{"workflow env holds the head", "${{ " + head + " }}", "", "", []string{head}},
		{"step env hides the job's", "", "${{ needs.ctx.outputs.sha }}", "${{ github.sha }}", []string{"github.sha"}},
		{"step env reads the job's", "", "${{ needs.ctx.outputs.sha }}", "${{ env.REF }}", []string{head}},
		{"literal", "", "main", "", nil},
		{"set nowhere in the file", "", "", "", []string{"env.REF"}},
	}
	env := func(indent, value string) string {
		if value == "" {
			return ""
		}
		return indent + "env: {REF: \"" + value + "\"}\n"
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			workflow := "on: workflow_run\n" + env("", c.workflow) + `jobs:
  ctx:
    outputs:
      sha: ${{ ` + head + ` }}
  test:
    needs: ctx
` + env("    ", c.job) + `    steps:
      - uses: actions/checkout@v4
` + env("        ", c.step) + `        with:
          ref: ${{ env.REF }}
`
			if got := checkoutSources(t, workflow); !reflect.DeepEqual(got, c.want) {
				t.Errorf("RefSources = %v, want %v", got, c.want)
			}
		})
	}
}

// TestRefSourcesConditions pins the `if:` a source carries: its job's and
// its step's, on every job gone through, and none of another branch's.
func TestRefSourcesConditions(t *testing.T) {
	const workflow = `on: workflow_run
jobs:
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
`
	jobs, err := parseGitHubWorkflowJobs([]byte(workflow), "ci", ".github/workflows/ci.yml")
	if err != nil {
		t.Fatal(err)
	}
	want := []ir.RefSource{
		{Ref: "github.head_ref", Conditions: []string{"job-second", "job-first", "step-w"}},
		{Ref: "github.sha", Conditions: []string{"job-second"}},
	}
	for _, j := range jobs {
		if j.Name == "ci/test" && !reflect.DeepEqual(j.Uses[0].RefSources, want) {
			t.Errorf("RefSources = %+v, want %+v", j.Uses[0].RefSources, want)
		}
	}
}

// TestRefSourcesStayBounded covers files built to make the search repeat
// itself: variables that each read the last one twice, and jobs whose two
// conditional outputs each read both of the job before.
func TestRefSourcesStayBounded(t *testing.T) {
	const head = "github.event.workflow_run.head_sha"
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
	const checkout = "  test:\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ %s }}\n"
	workflows := map[string]string{
		"variables": "on: workflow_run\njobs:\n  a:\n    outputs:\n      sha: ${{ steps.s.outputs.sha }}\n    steps:\n      - id: s\n        run: |\n" +
			variables.String() + "          echo \"sha=$V200\" >> $GITHUB_OUTPUT\n" + fmt.Sprintf(checkout, "needs.a.outputs.sha"),
		"jobs": "on: workflow_run\njobs:\n" + jobs.String() + fmt.Sprintf(checkout, "needs.j200.outputs.a"),
	}
	for name, workflow := range workflows {
		t.Run(name, func(t *testing.T) {
			got := slices.Compact(checkoutSources(t, workflow))
			if !reflect.DeepEqual(got, []string{head}) {
				t.Errorf("RefSources = %v, want %v", got, head)
			}
		})
	}
}

// checkoutSources is the Ref of each RefSources entry of the one checkout of the workflow's job
// test.
func checkoutSources(t *testing.T, workflow string) []string {
	t.Helper()
	jobs, err := parseGitHubWorkflowJobs([]byte(workflow), "ci", ".github/workflows/ci.yml")
	if err != nil {
		t.Fatal(err)
	}
	for _, j := range jobs {
		if j.Name == "ci/test" && len(j.Uses) == 1 {
			var refs []string
			for _, s := range j.Uses[0].RefSources {
				refs = append(refs, s.Ref)
			}
			return refs
		}
	}
	t.Fatal("no checkout in job test")
	return nil
}
