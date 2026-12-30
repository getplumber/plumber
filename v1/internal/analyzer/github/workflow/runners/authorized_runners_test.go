package runners

import (
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/analyzer/shared/runner"
	"github.com/getplumber/plumber/v1/internal/check"
	"github.com/getplumber/plumber/v1/internal/config"
	"github.com/getplumber/plumber/v1/internal/config/setting"
	"github.com/getplumber/plumber/v1/internal/report"
)

const ciPath = ".github/workflows/ci.yml"

func workflowOf(t *testing.T, path, text string) *model.Workflow {
	t.Helper()
	w, err := model.Parse(path, []byte(text))
	require.NoError(t, err)
	return w
}

func TestAuthorizedRunners(t *testing.T) {
	t.Parallel()
	type want struct {
		check        string
		needs        []check.Need
		commands     []string
		capabilities []string
	}
	declared := []config.Capability{{Name: "deploy"}}
	tests := []struct {
		name string
		cfg  setting.AuthorizedRunners
		want want
	}{
		{
			name: "the jobs that have a capability",
			want: want{
				check: "authorized_runners github.workflow.runners.authorized_runners", needs: []check.Need{need.Workflows, need.Imports},
				commands: []string{"make"}, capabilities: []string{"deploy", "secret_detection", "secrets_access"},
			},
		},
		{
			name: "every job: what it can do isn't read",
			cfg:  setting.AuthorizedRunners{AppliesTo: setting.RunnerScope{AllJobs: true}},
			want: want{check: "authorized_runners github.workflow.runners.authorized_runners", needs: []check.Need{need.Workflows, need.Imports}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ck := AuthorizedRunners(tt.cfg, declared)
			in, err := ck.Input(&document.Document{Workflows: []*model.Workflow{workflowOf(t, ciPath, "jobs:\n  a: {runs-on: x, steps: [{run: make}]}\n")}})
			require.NoError(t, err)
			input, ok := in.(authorizedRunnersInput)
			require.True(t, ok)
			require.Len(t, input.Jobs, 1)
			got := want{check: ck.Name + " " + ck.Policy, needs: ck.Needs, commands: input.Jobs[0].Commands}
			for _, c := range input.Config.Capabilities {
				got.capabilities = append(got.capabilities, c.Name)
			}
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestLabelSyntax(t *testing.T) {
	t.Parallel()
	matrix := []map[string]string{{"os": "Corp"}}
	type want struct {
		label runner.RunnerLabel
	}
	tests := []struct {
		name string
		text string
		want want
	}{
		{name: "a case that doesn't count", text: "Ubuntu-Latest", want: want{runner.RunnerLabel{Text: "Ubuntu-Latest", Match: "ubuntu-latest", Prefix: "ubuntu-latest", Suffix: "ubuntu-latest"}}},
		{name: "the matrix, in any case", text: "${{ matrix.OS }}", want: want{runner.RunnerLabel{Text: "Corp", Match: "corp", Prefix: "corp", Suffix: "corp"}}},
		{
			name: "an expression over two lines", text: "a-${{inputs.a ||\n  inputs.B}}-c",
			want: want{runner.RunnerLabel{
				Text: "a-${{ inputs.a || inputs.B }}-c", Match: "a-${{ inputs.a || inputs.b }}-c", Variable: true,
				Values: []string{"a--c", "a-\x00\x00-c"}, Prefix: "a-", Suffix: "-c",
			}},
		},
		{
			name: "an expression with braces in a string", text: "${{ fromJSON('{\"a\":{\"l\":\"gpu\"}}')[inputs.os].l }}",
			want: want{runner.RunnerLabel{
				Text: "${{ fromJSON('{\"a\":{\"l\":\"gpu\"}}')[inputs.os].l }}", Match: "${{ fromjson('{\"a\":{\"l\":\"gpu\"}}')[inputs.os].l }}",
				Variable: true, Values: []string{"", "\x00\x00"},
			}},
		},
		{
			name: "a run counter", text: "runs-on=${{github.run_id}}",
			want: want{runner.RunnerLabel{
				Text: "runs-on=${{ github.run_id }}", Match: "runs-on=${{ github.run_id }}", Variable: true,
				Values: []string{"runs-on=", "runs-on=\x00\x00"}, Prefix: "runs-on=", Digits: "(?s)^runs-on=[0-9]+$",
			}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, ok := labelSyntax.Requests(runner.RunnerAsk{Labels: []string{tt.text}}, matrix, func(...string) bool { return true })
			require.True(t, ok)
			require.Len(t, got, 1)
			require.Len(t, got[0].Labels, 1)
			assert.Equal(t, tt.want, want{label: got[0].Labels[0]})
		})
	}
}

func TestLabelSyntaxSettings(t *testing.T) {
	t.Parallel()
	type want struct {
		matches bool
	}
	tests := []struct {
		name    string
		pattern string
		label   string
		want    want
	}{
		{name: "an index, as written", pattern: "${{ fromJSON(inputs.r)[0] }}", label: "${{fromJSON(inputs.r)[0]}}", want: want{true}},
		{name: "a key, already escaped", pattern: `${{ matrix\['os'] }}`, label: "${{ matrix['os'] }}", want: want{true}},
		{name: "another index", pattern: "${{ fromJSON(inputs.r)[0] }}", label: "${{ fromJSON(inputs.r)[1] }}"},
		{name: "a class outside the expression", pattern: "x[12]-${{ a }}", label: "x1-${{ a }}", want: want{true}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			settings := labelSyntax.Settings(setting.AuthorizedRunners{ForbiddenLabels: []string{tt.pattern}}, nil)
			requests, ok := labelSyntax.Requests(runner.RunnerAsk{Labels: []string{tt.label}}, nil, func(...string) bool { return true })
			require.True(t, ok)
			assert.Equal(t, tt.want, want{matches: regexp.MustCompile(settings.ForbiddenLabels[0].Regex).MatchString(requests[0].Labels[0].Match)})
		})
	}
}

func TestRunnerJobs(t *testing.T) {
	t.Parallel()
	type job struct {
		name, file string
		line       int
		requests   int
		commands   []string
	}
	type want struct {
		jobs     []job
		degraded []report.Degradation
	}
	const text = `jobs:
  call:
    uses: ./.github/workflows/b.yml
  none:
    steps: []
  build:
    strategy: {matrix: {os: [a, b]}}
    runs-on:
      - ${{ matrix.os }}
    steps:
      - run: make
`
	imported := workflowOf(t, "https://github.com/acme/ci/blob/v1/w.yml", "jobs:\n  scan:\n    runs-on: {group: g}\n")
	tests := []struct {
		name    string
		text    string
		allJobs bool
		want    want
	}{
		{
			name: "the jobs that ask for a runner, those of an imported workflow too", text: text,
			want: want{jobs: []job{{name: "build", file: ciPath, line: 9, requests: 2, commands: []string{"make"}}, {name: "scan", file: imported.Plumber.Path, line: 3, requests: 1}}},
		},
		{
			name: "every job: what it can do isn't read", text: text, allJobs: true,
			want: want{jobs: []job{{name: "build", file: ciPath, line: 9, requests: 2}, {name: "scan", file: imported.Plumber.Path, line: 3, requests: 1}}},
		},
		{
			name: "too much text", text: "jobs:\n  a: {runs-on: " + strings.Repeat("a", document.MaxFileText) + "}\n",
			want: want{
				jobs:     []job{{name: "scan", file: imported.Plumber.Path, line: 3, requests: 1}},
				degraded: []report.Degradation{{Subject: "the runners of " + ciPath, Reason: "the file has too many of them"}},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			doc := &document.Document{
				Workflows: []*model.Workflow{workflowOf(t, ciPath, tt.text)}, Degraded: &analyzer.Degraded{},
				Imports: document.Imports{Workflows: []*model.Workflow{imported}},
			}
			var got want
			for _, j := range runnerJobs(doc, tt.allJobs) {
				got.jobs = append(got.jobs, job{name: j.Name, file: j.File, line: j.Line, requests: len(j.Requests), commands: j.Commands})
			}
			got.degraded = doc.Degraded.List()
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestRunnerAskOf(t *testing.T) {
	t.Parallel()
	labels := func(values ...string) []model.Scalar {
		var out []model.Scalar
		for _, v := range values {
			out = append(out, model.Scalar{Value: v})
		}
		return out
	}
	type want struct {
		ask runner.RunnerAsk
	}
	tests := []struct {
		name string
		job  model.Job
		want want
	}{
		{name: "no runs-on"},
		{name: "a call of a workflow", job: model.Job{Uses: "./w.yml", RunsOn: &model.RunsOn{Labels: labels("a")}}},
		{name: "blanks", job: model.Job{RunsOn: &model.RunsOn{Labels: labels(" a ", " "), Group: model.Scalar{Value: " g "}}}, want: want{runner.RunnerAsk{Labels: []string{"a"}, Group: "g"}}},
		{name: "one text", job: model.Job{RunsOn: &model.RunsOn{Labels: labels("a=1/b=2"), Plumber: model.RunsOnFacts{OneText: true}}}, want: want{runner.RunnerAsk{Labels: []string{"a=1/b=2"}, OneText: true}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, want{ask: runnerAskOf(tt.job)})
		})
	}
}

func TestKeyValues(t *testing.T) {
	t.Parallel()
	type want struct {
		labels []string
	}
	tests := []struct {
		text string
		want want
	}{
		{"corp", want{[]string{"corp"}}},
		{"a/b", want{[]string{"a/b"}}},
		{"a=1/b", want{[]string{"a=1/b"}}},
		{"=1/b=2", want{[]string{"=1/b=2"}}},
		{"a=1/b=2", want{[]string{"a=1", "b=2"}}},
		{"runs-on=${{ a/b }}/runner=2cpu", want{[]string{"runs-on=${{ a/b }}", "runner=2cpu"}}},
		{"${{ a }}=1/b=2", want{[]string{"${{ a }}=1/b=2"}}},
	}
	for _, tt := range tests {
		t.Run(tt.text, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, want{labels: keyValues(tt.text)})
		})
	}
}

func TestRunnerLine(t *testing.T) {
	t.Parallel()
	type want struct {
		line int
	}
	tests := []struct {
		name string
		on   model.RunsOn
		want want
	}{
		{name: "the first label", on: model.RunsOn{Labels: []model.Scalar{{Line: 3}, {Line: 4}}, Group: model.Scalar{Line: 2}}, want: want{3}},
		{name: "the group", on: model.RunsOn{Group: model.Scalar{Line: 2}}, want: want{2}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, want{line: runnerLine(tt.on)})
		})
	}
}
