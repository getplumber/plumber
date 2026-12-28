package model

import (
	"testing"

	"github.com/stretchr/testify/assert"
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
