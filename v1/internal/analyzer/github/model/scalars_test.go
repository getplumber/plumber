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

func TestScalars(t *testing.T) {
	t.Parallel()
	type want struct {
		values map[string]string
	}
	tests := []struct {
		name string
		yaml string
		want want
	}{
		{name: "none"},
		{name: "not a mapping", yaml: "a\n"},
		{name: "scalars only", yaml: "a: 1\nb: [c]\nd: x\n", want: want{values: map[string]string{"a": "1", "d": "x"}}},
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
			value, found := Lookup(map[string]string{"Ref": "main"}, tt.key)
			assert.Equal(t, tt.want, want{value: value, found: found})
		})
	}
}
