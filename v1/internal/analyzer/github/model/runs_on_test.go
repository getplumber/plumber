package model

import (
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMatrixVariable(t *testing.T) {
	t.Parallel()
	type want struct {
		names []string
	}
	tests := []struct {
		name string
		text string
		want want
	}{
		{name: "none", text: "${{ inputs.os }}"},
		{name: "one value of the matrix", text: "a-${{ Matrix.OS }}", want: want{[]string{"${{ Matrix.OS }}", "OS"}}},
		{name: "a value inside a value", text: "${{ matrix.settings.host }}"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, want{names: MatrixVariable().FindStringSubmatch(tt.text)})
		})
	}
}

func TestRunsOn(t *testing.T) {
	t.Parallel()
	combinations := []map[string]string{{"os": "a"}}
	type want struct {
		runsOn *RunsOn
	}
	tests := []struct {
		name string
		yaml string
		want want
	}{
		{name: "none"},
		{name: "one label", yaml: "corp\n", want: want{&RunsOn{Labels: []Scalar{{Value: "corp", Line: 1}}, Plumber: RunsOnFacts{OneText: true}}}},
		{name: "a list", yaml: "- self-hosted\n- \"\"\n- ${{ matrix.os }}\n", want: want{&RunsOn{
			Labels: []Scalar{{Value: "self-hosted", Line: 1}, {Value: "${{ matrix.os }}", Line: 3}}, Plumber: RunsOnFacts{Combinations: combinations},
		}}},
		{name: "a group and a label", yaml: "group: g\nlabels: corp\n", want: want{&RunsOn{Labels: []Scalar{{Value: "corp", Line: 2}}, Group: Scalar{Value: "g", Line: 1}}}},
		{name: "a group of the matrix", yaml: "group: ${{ matrix.os }}\n", want: want{&RunsOn{Group: Scalar{Value: "${{ matrix.os }}", Line: 1}, Plumber: RunsOnFacts{Combinations: combinations}}}},
		{name: "neither", yaml: "a: b\n", want: want{&RunsOn{}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, want{runsOn: runsOn(node(t, tt.yaml), labelLists{}, func() []map[string]string { return combinations })})
		})
	}
}

func TestLabelListsOf(t *testing.T) {
	t.Parallel()
	type want struct {
		labels []Scalar
		lists  int
	}
	tests := []struct {
		name string
		yaml string
		want want
	}{
		{name: "a list read twice, kept once", yaml: "- a\n", want: want{[]Scalar{{Value: "a", Line: 1}}, 1}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			lists, n := labelLists{}, node(t, tt.yaml)
			first := lists.of(n)
			assert.Equal(t, tt.want.labels, first)
			assert.Equal(t, tt.want, want{labels: lists.of(n), lists: len(lists)})
		})
	}
}

func TestRunsOnRunners(t *testing.T) {
	t.Parallel()
	type want struct {
		runners []string
	}
	tests := []struct {
		name string
		job  string
		want want
	}{
		{name: "none", job: "{}", want: want{runners: []string{}}},
		{name: "labels", job: "{runs-on: [self-hosted, linux]}", want: want{runners: []string{"self-hosted", "linux"}}},
		{name: "a group, which can hold any runner", job: "{runs-on: {group: big, labels: ubuntu-latest}}", want: want{runners: []string{}}},
		{name: "a value of the matrix", job: "{runs-on: \"${{ matrix.os }}\", strategy: {matrix: {os: [ubuntu-latest, macos-latest]}}}", want: want{runners: []string{"macos-latest", "ubuntu-latest"}}},
		{name: "a value inside a value", job: "{runs-on: \"${{ matrix.on.OS }}\", strategy: {matrix: {on: [{os: ubuntu-latest, x: {}}]}}}", want: want{runners: []string{"ubuntu-latest"}}},
		{name: "a value inside a value, with brackets", job: "{runs-on: \"${{ matrix['on'].os }}\", strategy: {matrix: {on: [{os: ubuntu-latest}]}}}", want: want{runners: []string{"ubuntu-latest"}}},
		{
			name: "labels past maxMatrixRefs, as written",
			job:  "{runs-on: [\"${{ matrix.n }}\", \"x${{ matrix.n }}\"], strategy: {matrix: {n: " + list(maxMatrixRefs) + "}}}",
			want: want{runners: append(slices.Sorted(slices.Values(strings.Split(strings.Trim(list(maxMatrixRefs), "[]"), ", "))), "x${{ matrix.n }}")},
		},
		{name: "an expression", job: "{runs-on: \"${{ inputs.os }}\"}", want: want{runners: []string{"${{ inputs.os }}"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			w, err := Parse("ci.yml", []byte("on: push\njobs:\n  a: "+tt.job+"\n"))
			require.NoError(t, err)
			assert.Equal(t, tt.want, want{runners: w.Jobs[0].RunsOn.Runners()})
		})
	}
}
