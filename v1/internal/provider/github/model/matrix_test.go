package model

import (
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

// list returns the YAML flow sequence [0, 1, …, n-1].
func list(n int) string {
	items := make([]string, n)
	for i := range items {
		items[i] = strconv.Itoa(i)
	}
	return "[" + strings.Join(items, ", ") + "]"
}

func TestExpandMatrixRef(t *testing.T) {
	t.Parallel()
	many := make([]map[string]string, maxMatrixRefs+1)
	for i := range many {
		many[i] = map[string]string{"v": strconv.Itoa(i)}
	}
	type want struct {
		refs []string
	}
	tests := []struct {
		name   string
		ref    string
		combos []map[string]string
		want   want
	}{
		{
			name:   "one key, sorted without duplicates",
			ref:    "node:${{ matrix.v }}",
			combos: []map[string]string{{"v": "22"}, {"v": "20"}, {"v": "22"}},
			want:   want{refs: []string{"node:20", "node:22"}},
		},
		{
			name:   "two keys, one used twice, with or without spaces",
			ref:    "${{matrix.img}}:${{ matrix.v }}-${{ matrix.v }}",
			combos: []map[string]string{{"img": "node", "v": "1"}, {"img": "bun", "v": "1"}},
			want:   want{refs: []string{"bun:1-1", "node:1-1"}},
		},
		{
			name:   "key and context in another case",
			ref:    "node:${{ MATRIX.V }}",
			combos: []map[string]string{{"v": "22"}},
			want:   want{refs: []string{"node:22"}},
		},
		{name: "no matrix value in the reference", ref: "node:22", combos: []map[string]string{{"v": "1"}}},
		{name: "another expression", ref: "${{ matrix.v }}${{ env.TAG }}", combos: []map[string]string{{"v": "1"}}},
		{name: "key without a value", ref: "node:${{ matrix.w }}", combos: []map[string]string{{"v": "1"}}},
		{
			name:   "key missing from one combination",
			ref:    "node:${{ matrix.v }}",
			combos: []map[string]string{{"v": "1"}, {}},
		},
		{name: "no combination", ref: "node:${{ matrix.v }}"},
		{name: "more references than maxMatrixRefs", ref: "node:${{ matrix.v }}", combos: many},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.refs, expandMatrixRef(tt.ref, tt.combos))
		})
	}
}

func TestMatrixCombinations(t *testing.T) {
	t.Parallel()
	type want struct {
		combos []map[string]string
	}
	tests := []struct {
		name     string
		strategy string // YAML of the strategy; empty for a job without one
		want     want
	}{
		{name: "no strategy"},
		{
			name:     "one axis",
			strategy: "matrix: {v: [20, 22, 22]}",
			want:     want{combos: []map[string]string{{"v": "20"}, {"v": "22"}, {"v": "22"}}},
		},
		{
			name:     "two axes, in the order of their names",
			strategy: "matrix: {v: [1], img: [node, bun]}",
			want:     want{combos: []map[string]string{{"img": "node", "v": "1"}, {"img": "bun", "v": "1"}}},
		},
		{
			name:     "keys lowercased, as GitHub matches them",
			strategy: "matrix: {Image: [node]}",
			want:     want{combos: []map[string]string{{"image": "node"}}},
		},
		{
			name:     "float and boolean as GitHub reads them",
			strategy: "matrix: {v: [3.10, true]}",
			want:     want{combos: []map[string]string{{"v": "3.1"}, {"v": "true"}}},
		},
		{
			name:     "exclude",
			strategy: "matrix:\n  img: [node, bun]\n  v: [1, 2]\n  exclude:\n    - {img: bun, v: 2}\n    - not a mapping\n",
			want:     want{combos: []map[string]string{{"img": "node", "v": "1"}, {"img": "node", "v": "2"}, {"img": "bun", "v": "1"}}},
		},
		{
			name:     "include merged into matching combinations",
			strategy: "matrix:\n  img: [node, bun]\n  include:\n    - {img: node, tag: latest}\n    - {img: bun, tag: canary}\n",
			want:     want{combos: []map[string]string{{"img": "node", "tag": "latest"}, {"img": "bun", "tag": "canary"}}},
		},
		{
			name:     "include that matches nothing runs alone",
			strategy: "matrix:\n  img: [node]\n  include:\n    - {img: deno}\n",
			want:     want{combos: []map[string]string{{"img": "node"}, {"img": "deno"}}},
		},
		{
			name:     "include only",
			strategy: "matrix:\n  include:\n    - {img: node:1}\n    - {img: node:2}\n",
			want:     want{combos: []map[string]string{{"img": "node:1"}, {"img": "node:2"}}},
		},
		{
			name:     "axis decided at run time has no value",
			strategy: "matrix: {v: '${{ fromJSON(x) }}'}",
			want:     want{combos: []map[string]string{{}}},
		},
		{name: "expression in a value", strategy: "matrix: {v: ['${{ env.V }}']}", want: want{combos: []map[string]string{{}}}},
		{name: "value that is a list", strategy: "matrix: {v: [[1, 2]]}", want: want{combos: []map[string]string{{}}}},
		{name: "matrix decided at run time", strategy: "matrix: ${{ fromJSON(x) }}"},
		{name: "no matrix", strategy: "fail-fast: false"},
		{name: "strategy not a mapping", strategy: "- a"},
		{name: "17 x 16 combinations, over maxMatrixJobs", strategy: "matrix: {a: " + list(17) + ", b: " + list(16) + "}"},
		{
			name:     "256 combinations and one include of its own",
			strategy: "matrix:\n  a: " + list(16) + "\n  b: " + list(16) + "\n  include:\n    - {a: x}\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			strategy := node(t, tt.strategy)
			assert.Equal(t, tt.want.combos, matrixCombinations(strategy))
		})
	}
}

func TestInclude(t *testing.T) {
	t.Parallel()
	type want struct {
		combos []map[string]any
	}
	tests := []struct {
		name    string
		combos  []map[string]any
		entries []map[string]any
		axes    []string
		want    want
	}{
		{
			name:    "merged into the combination it matches",
			combos:  []map[string]any{{"img": "node"}, {"img": "bun"}},
			entries: []map[string]any{{"img": "node", "tag": "latest"}},
			axes:    []string{"img"},
			want:    want{combos: []map[string]any{{"img": "node", "tag": "latest"}, {"img": "bun"}}},
		},
		{
			name:    "no axis key: merged into every combination",
			combos:  []map[string]any{{"img": "node"}, {"img": "bun"}},
			entries: []map[string]any{{"tag": "latest"}},
			axes:    []string{"img"},
			want:    want{combos: []map[string]any{{"img": "node", "tag": "latest"}, {"img": "bun", "tag": "latest"}}},
		},
		{
			name:    "matches nothing: added after the combinations",
			combos:  []map[string]any{{"img": "node"}},
			entries: []map[string]any{{"img": "deno"}},
			axes:    []string{"img"},
			want:    want{combos: []map[string]any{{"img": "node"}, {"img": "deno"}}},
		},
		{
			name:    "no combination: every entry is added",
			entries: []map[string]any{{"img": "a"}, {"img": "b"}},
			want:    want{combos: []map[string]any{{"img": "a"}, {"img": "b"}}},
		},
		{
			name:   "no entry",
			combos: []map[string]any{{"img": "node"}},
			axes:   []string{"img"},
			want:   want{combos: []map[string]any{{"img": "node"}}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.combos, include(tt.combos, tt.entries, tt.axes))
		})
	}
}

func TestProduct(t *testing.T) {
	t.Parallel()
	type want struct {
		combos []map[string]any
		ok     bool
	}
	tests := []struct {
		name   string
		matrix map[string]any
		axes   []string
		want   want
	}{
		{name: "no axis", matrix: map[string]any{}, want: want{ok: true}},
		{
			name:   "two axes",
			matrix: map[string]any{"a": []any{1, 2}, "b": []any{"x"}},
			axes:   []string{"a", "b"},
			want:   want{combos: []map[string]any{{"a": 1, "b": "x"}, {"a": 2, "b": "x"}}, ok: true},
		},
		{
			name:   "axis that is no list counts for one value",
			matrix: map[string]any{"a": "${{ fromJSON(x) }}"},
			axes:   []string{"a"},
			want:   want{combos: []map[string]any{{"a": runtimeValue{}}}, ok: true},
		},
		{
			name:   "axis without a value: no combination",
			matrix: map[string]any{"a": []any{}},
			axes:   []string{"a"},
			want:   want{combos: []map[string]any{}, ok: true},
		},
		{
			name:   "more combinations than maxMatrixJobs",
			matrix: map[string]any{"a": make([]any, maxMatrixJobs+1)},
			axes:   []string{"a"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, ok := product(tt.matrix, tt.axes)
			assert.Equal(t, tt.want.combos, got)
			assert.Equal(t, tt.want.ok, ok)
		})
	}
}

func TestMatches(t *testing.T) {
	t.Parallel()
	combo := map[string]any{"img": "node", "v": 1}
	type want struct {
		match bool
	}
	tests := []struct {
		name  string
		entry map[string]any
		only  []string
		want  want
	}{
		{name: "every key equal", entry: map[string]any{"img": "node", "v": 1}, want: want{match: true}},
		{name: "one key differs", entry: map[string]any{"img": "node", "v": 2}},
		{name: "key the combination doesn't have", entry: map[string]any{"tag": "x"}},
		{name: "same value, another type", entry: map[string]any{"v": "1"}},
		{name: "empty entry", entry: map[string]any{}, want: want{match: true}},
		{name: "only the listed keys count", entry: map[string]any{"img": "node", "v": 2}, only: []string{"img"}, want: want{match: true}},
		{name: "a listed key differs", entry: map[string]any{"img": "bun", "v": 1}, only: []string{"img"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.match, matches(combo, tt.entry, tt.only))
		})
	}
}

func TestMatrixEntries(t *testing.T) {
	t.Parallel()
	type want struct {
		entries []map[string]any
	}
	tests := []struct {
		name string
		v    any
		want want
	}{
		{
			name: "mappings of the list, the rest dropped",
			v:    []any{map[string]any{"a": 1}, "not a mapping", map[string]any{"b": 2}},
			want: want{entries: []map[string]any{{"a": 1}, {"b": 2}}},
		},
		{name: "not a list", v: map[string]any{"a": 1}},
		{name: "absent", v: nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.entries, matrixEntries(tt.v))
		})
	}
}

func TestMatrixScalar(t *testing.T) {
	t.Parallel()
	type want struct {
		s  string
		ok bool
	}
	tests := []struct {
		name string
		v    any
		want want
	}{
		{name: "string", v: "node", want: want{s: "node", ok: true}},
		{name: "string with an expression", v: "${{ env.V }}"},
		{name: "int", v: 22, want: want{s: "22", ok: true}},
		{name: "int64", v: int64(22), want: want{s: "22", ok: true}},
		{name: "uint64", v: uint64(22), want: want{s: "22", ok: true}},
		{name: "float", v: 3.10, want: want{s: "3.1", ok: true}},
		{name: "bool", v: true, want: want{s: "true", ok: true}},
		{name: "list", v: []any{1}},
		{name: "run-time value", v: runtimeValue{}},
		{name: "null", v: nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, ok := matrixScalar(tt.v)
			assert.Equal(t, tt.want.s, got)
			assert.Equal(t, tt.want.ok, ok)
		})
	}
}
