package github

import (
	"fmt"
	"reflect"
	"strings"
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
  group-one-label:
    runs-on: {group: corp-runners, labels: ubuntu-latest}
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
				{Label: "runs-on=${{ github.run_id }}", Expression: true, Written: "runs-on=${{ github.run_id }}/runner=8cpu-linux-x64"},
				{Label: "runner=8cpu-linux-x64", Written: "runs-on=${{ github.run_id }}/runner=8cpu-linux-x64"},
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
		"ci/group-one-label": {
			labels:     []ir.RunnerLabel{{Label: "ubuntu-latest"}},
			group:      "corp-runners",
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

// TestRunnerMatrix pins the runner of each matrix combination: matrix values written into the
// labels and group, identical runners listed once, another expression kept, and nothing when
// the runner reads no matrix value or the matrix is computed at run time.
func TestRunnerMatrix(t *testing.T) {
	const workflow = `name: CI
on: push
jobs:
  os:
    runs-on: ${{ matrix.os }}
    strategy:
      matrix:
        os: [ubuntu-latest, corp-linux]
        node: [20, 22]
    steps: [{run: make}]
  mixed:
    runs-on: [self-hosted, "${{ matrix.size }}", "pool=${{ inputs.pool }}"]
    strategy: {matrix: {size: [large]}}
    steps: [{run: make}]
  group:
    runs-on: {group: "${{ matrix.group }}"}
    strategy: {matrix: {group: [corp-a]}}
    steps: [{run: make}]
  computed:
    runs-on: ${{ matrix.os }}
    strategy: {matrix: "${{ fromJSON(needs.setup.outputs.m) }}"}
    steps: [{run: make}]
  plain:
    runs-on: ubuntu-latest
    strategy: {matrix: {node: [20]}}
    steps: [{run: make}]
  nested:
    runs-on: ${{ matrix.cfg.runner }}
    strategy:
      matrix:
        cfg: [{runner: corp-linux, arch: x64}, {runner: ubuntu-latest, arch: arm64}]
    steps: [{run: make}]
`
	tests := map[string][]ir.RunnerCombination{
		"ci/os": {
			{Matrix: map[string]string{"os": "corp-linux"}, Labels: []ir.RunnerLabel{{Label: "corp-linux"}}},
			{Matrix: map[string]string{"os": "ubuntu-latest"}, Labels: []ir.RunnerLabel{{Label: "ubuntu-latest"}}},
		},
		"ci/mixed": {
			{Matrix: map[string]string{"size": "large"}, Labels: []ir.RunnerLabel{
				{Label: "self-hosted"}, {Label: "large"}, {Label: "pool=${{ inputs.pool }}", Expression: true},
			}},
		},
		"ci/group":    {{Matrix: map[string]string{"group": "corp-a"}, Group: "corp-a"}},
		"ci/computed": nil,
		"ci/plain":    nil,
		"ci/nested": {
			{Matrix: map[string]string{"cfg.runner": "corp-linux"}, Labels: []ir.RunnerLabel{{Label: "corp-linux"}}},
			{Matrix: map[string]string{"cfg.runner": "ubuntu-latest"}, Labels: []ir.RunnerLabel{{Label: "ubuntu-latest"}}},
		},
	}
	jobs, err := parseGitHubWorkflowJobs([]byte(workflow), "ci", ".github/workflows/ci.yml")
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]ir.Job{}
	for _, j := range jobs {
		byName[j.Name] = j
	}
	for name, want := range tests {
		t.Run(name, func(t *testing.T) {
			if got := byName[name].RunnerMatrix; !reflect.DeepEqual(got, want) {
				t.Errorf("got %+v, want %+v", got, want)
			}
		})
	}
}

// TestRunnerMatrixCap pins both sides of maxMatrixCombinations: a runs-on reading a matrix
// axis of 64 distinct values lists 64 runners, one of 65 lists none, so the label stands
// alone as a single runner an expression decides.
func TestRunnerMatrixCap(t *testing.T) {
	for _, n := range []int{maxMatrixCombinations, maxMatrixCombinations + 1} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			values := make([]string, n)
			for i := range values {
				values[i] = fmt.Sprintf("runner-%d", i)
			}
			workflow := "name: CI\non: push\njobs:\n  wide:\n    runs-on: ${{ matrix.os }}\n" +
				"    strategy:\n      matrix:\n        os: [" + strings.Join(values, ", ") + "]\n" +
				"    steps: [{run: make}]\n"
			jobs, err := parseGitHubWorkflowJobs([]byte(workflow), "ci", ".github/workflows/ci.yml")
			if err != nil {
				t.Fatal(err)
			}
			want := n
			if n > maxMatrixCombinations {
				want = 0
			}
			if got := len(jobs[0].RunnerMatrix); got != want {
				t.Errorf("RunnerMatrix lists %d runners, want %d", got, want)
			}
		})
	}
}
