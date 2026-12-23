package model

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestScalar(t *testing.T) {
	t.Parallel()
	type want struct {
		text string
	}
	tests := []struct {
		name string
		yaml string
		want want
	}{
		{name: "none"},
		{name: "a scalar as written", yaml: "0x1F\n", want: want{text: "0x1F"}},
		{name: "a mapping", yaml: "a: b\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.text, scalar(node(t, tt.yaml)))
		})
	}
}

func TestSequence(t *testing.T) {
	t.Parallel()
	type want struct {
		items []string
	}
	tests := []struct {
		name string
		yaml string
		want want
	}{
		{name: "none"},
		{name: "one scalar", yaml: "CI\n", want: want{items: []string{"CI"}}},
		{name: "a sequence, an alias included", yaml: "[&a CI, *a, {b: c}]\n", want: want{items: []string{"CI", "CI"}}},
		{name: "a mapping", yaml: "a: b\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.items, sequence(node(t, tt.yaml)))
		})
	}
}

func TestLocatedSequence(t *testing.T) {
	t.Parallel()
	type want struct {
		items []Scalar
	}
	tests := []struct {
		name string
		yaml string
		want want
	}{
		{name: "none"},
		{name: "one scalar", yaml: "CI\n", want: want{items: []Scalar{{Value: "CI", Line: 1}}}},
		{name: "each item on its line", yaml: "- a\n- ''\n- {b: c}\n- 1\n", want: want{items: []Scalar{{Value: "a", Line: 1}, {Value: "1", Line: 4, Rewritten: true}}}},
		{name: "a mapping", yaml: "a: b\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, want{items: locatedSequence(node(t, tt.yaml))})
		})
	}
}

func TestScalars(t *testing.T) {
	t.Parallel()
	type want struct {
		values map[string]Scalar
	}
	tests := []struct {
		name string
		yaml string
		want want
	}{
		{name: "none"},
		{name: "not a mapping", yaml: "a\n"},
		{name: "scalars only", yaml: "a: 1\nb: [c]\nd: x\ne: ~\nf: '1'\ng: False\n", want: want{values: map[string]Scalar{
			"a": {Value: "1", Line: 1, Rewritten: true}, "d": {Value: "x", Line: 3}, "e": {Value: "~", Line: 4, Rewritten: true},
			"f": {Value: "1", Line: 5}, "g": {Value: "False", Line: 6},
		}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.values, scalars(node(t, tt.yaml)))
		})
	}
}

func TestLookup(t *testing.T) {
	t.Parallel()
	type want struct {
		value string
		found bool
	}
	tests := []struct {
		name string
		key  string
		want want
	}{
		{name: "in another case", key: "REF", want: want{value: "main", found: true}},
		{name: "missing", key: "path"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			value, found := Lookup(map[string]Scalar{"Ref": {Value: "main"}}, tt.key)
			assert.Equal(t, tt.want, want{value: value.Value, found: found})
		})
	}
}

func TestScalarLineAt(t *testing.T) {
	t.Parallel()
	type want struct {
		line int
	}
	tests := []struct {
		name string
		yaml string
		want want
	}{
		{name: "text kept as written", yaml: "|\n  a\n  b\n  c\n", want: want{line: 4}},
		{name: "joined lines", yaml: ">\n  a\n  b\n  c\n", want: want{line: 2}},
		{name: "on the key's line", yaml: "a\n", want: want{line: 1}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.line, located(node(t, tt.yaml)).LineAt(3))
		})
	}
}
