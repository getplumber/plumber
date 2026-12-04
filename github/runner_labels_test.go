package github

import (
	"reflect"
	"testing"

	"github.com/getplumber/plumber/internal/ir"
)

const runnerLabelsWorkflow = `name: CI
on: push
jobs:
  hosted:
    runs-on: ubuntu-latest
    steps: [{run: make}]
  list:
    runs-on: [self-hosted, corp, linux]
    steps: [{run: make}]
  on-demand-list:
    runs-on:
      - runs-on=${{ github.run_id }}
      - runner=8cpu-linux-x64
      - disk=large
    steps: [{run: make}]
  on-demand-string:
    runs-on: "runs-on=${{ github.run_id }}/runner=8cpu-linux-x64"
    steps: [{run: make}]
  slash-label:
    runs-on: corp/linux
    steps: [{run: make}]
  group:
    runs-on:
      group: corp-runners
      labels: [linux, x64]
    steps: [{run: make}]
  group-only:
    runs-on: {group: "${{ vars.GROUP }}"}
    steps: [{run: make}]
  matrix:
    runs-on: ${{ matrix.os }}
    strategy: {matrix: {os: [ubuntu-latest]}}
    steps: [{run: make}]
  none:
    uses: org/repo/.github/workflows/w.yml@v1
`

// TestParseGitHubRunnerLabels pins the runs-on labels as written: an expression in one label
// keeps the literal ones next to it, the on-demand string form splits into its key=value
// segments while a plain label with a slash stays whole, and the object form yields its
// group and labels. RunsOn and RunsOnExpression keep their meaning for their own readers.
func TestParseGitHubRunnerLabels(t *testing.T) {
	type want struct {
		labels     []ir.RunnerLabel
		group      string
		groupExpr  bool
		runsOn     []string
		runsOnExpr bool
	}
	tests := map[string]want{
		"ci/hosted": {
			labels: []ir.RunnerLabel{{Label: "ubuntu-latest"}},
			runsOn: []string{"ubuntu-latest"},
		},
		"ci/list": {
			labels: []ir.RunnerLabel{{Label: "self-hosted"}, {Label: "corp"}, {Label: "linux"}},
			runsOn: []string{"self-hosted", "corp", "linux"},
		},
		"ci/on-demand-list": {
			labels: []ir.RunnerLabel{
				{Label: "runs-on=${{ github.run_id }}", Expression: true},
				{Label: "runner=8cpu-linux-x64"},
				{Label: "disk=large"},
			},
			runsOnExpr: true,
		},
		"ci/on-demand-string": {
			labels: []ir.RunnerLabel{
				{Label: "runs-on=${{ github.run_id }}", Expression: true},
				{Label: "runner=8cpu-linux-x64"},
			},
			runsOnExpr: true,
		},
		"ci/slash-label": {
			labels: []ir.RunnerLabel{{Label: "corp/linux"}},
			runsOn: []string{"corp/linux"},
		},
		"ci/group": {
			labels:     []ir.RunnerLabel{{Label: "linux"}, {Label: "x64"}},
			group:      "corp-runners",
			runsOnExpr: true,
		},
		"ci/group-only": {
			group:      "${{ vars.GROUP }}",
			groupExpr:  true,
			runsOnExpr: true,
		},
		"ci/matrix": {
			labels:     []ir.RunnerLabel{{Label: "${{ matrix.os }}", Expression: true}},
			runsOnExpr: true,
		},
		"ci/none": {},
	}
	jobs, err := parseGitHubWorkflowJobs([]byte(runnerLabelsWorkflow), "ci", ".github/workflows/ci.yml")
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]ir.Job{}
	for _, j := range jobs {
		byName[j.Name] = j
	}
	for name, w := range tests {
		t.Run(name, func(t *testing.T) {
			j, ok := byName[name]
			if !ok {
				t.Fatalf("no job %s", name)
			}
			got := want{j.RunnerLabels, j.RunnerGroup, j.RunnerGroupExpression, j.RunsOn, j.RunsOnExpression}
			if !reflect.DeepEqual(got, w) {
				t.Errorf("got %+v, want %+v", got, w)
			}
		})
	}
}

// TestSplitKeyValueLabels pins when the single-string form splits: at each `/` outside an
// expression, and only when every segment is key=value.
func TestSplitKeyValueLabels(t *testing.T) {
	tests := map[string][]string{
		"ubuntu-latest":          {"ubuntu-latest"},
		"corp/linux":             {"corp/linux"},
		"runner=2cpu/disk=large": {"runner=2cpu", "disk=large"},
		"runs-on=${{ github.run_id }}/runner=2cpu": {"runs-on=${{ github.run_id }}", "runner=2cpu"},
		"runs-on=${{ format('a/b') }}/runner=2cpu": {"runs-on=${{ format('a/b') }}", "runner=2cpu"},
		"runner=2cpu/linux":                        {"runner=2cpu/linux"},
		"${{ inputs.k }}=x/runner=2cpu":            {"${{ inputs.k }}=x/runner=2cpu"},
		"runner=2cpu/":                             {"runner=2cpu/"},
	}
	for in, want := range tests {
		t.Run(in, func(t *testing.T) {
			if got := splitKeyValueLabels(in); !reflect.DeepEqual(got, want) {
				t.Errorf("splitKeyValueLabels(%q) = %q, want %q", in, got, want)
			}
		})
	}
}
