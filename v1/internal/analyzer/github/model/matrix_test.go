package model

import (
	"cmp"
	"math"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/yamldoc"
)

func list(n int) string {
	items := make([]string, n)
	for i := range items {
		items[i] = strconv.Itoa(i)
	}
	return "[" + strings.Join(items, ", ") + "]"
}

func TestExpandMatrix(t *testing.T) {
	t.Parallel()
	many := make([]map[string]string, maxMatrixRefs+1)
	for i := range many {
		many[i] = map[string]string{"v": strconv.Itoa(i)}
	}
	all := make([]string, maxMatrixRefs)
	for i := range all {
		all[i] = strconv.Itoa(i)
	}
	slices.Sort(all)
	type want struct {
		refs []string
	}
	tests := []struct {
		name   string
		ref    string
		combos []map[string]string
		budget int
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
		{
			name:   "brackets, dots and another case",
			ref:    "${{ matrix['T']['image'] }}:${{ Matrix [ 'v-1' ] }}-${{ matrix.t['image'] }}-${{ matrix['t'].image }}",
			combos: []map[string]string{{"t.image": "node", "v-1": "22"}},
			want:   want{refs: []string{"node:22-node-node"}},
		},
		{name: "a value that holds others", ref: "${{ matrix.t }}", combos: []map[string]string{{"t.image": "node"}}},
		{name: "a place in a list", ref: "${{ matrix.t[0] }}", combos: []map[string]string{{"t": "node"}}},
		{name: "a value with a fallback", ref: "${{ matrix.v || 'x' }}", combos: []map[string]string{{"v": "node"}}},
		{name: "no matrix value in the reference", ref: "node:22", combos: []map[string]string{{"v": "1"}}},
		{name: "another expression", ref: "${{ matrix.v }}${{ env.TAG }}", combos: []map[string]string{{"v": "1"}}},
		{name: "key without a value", ref: "node:${{ matrix.w }}", combos: []map[string]string{{"v": "1"}}},
		{
			name:   "key missing from one combination",
			ref:    "node:${{ matrix.v }}",
			combos: []map[string]string{{"v": "1"}, {}},
		},
		{
			name:   "an empty value, for a job without a container",
			ref:    "${{ matrix.v }}",
			combos: []map[string]string{{"v": ""}, {"v": "node"}},
			want:   want{refs: []string{"node"}},
		},
		{
			name:   "maxMatrixRefs references and an empty value",
			ref:    "${{ matrix.v }}",
			combos: append([]map[string]string{{"v": ""}}, many[:maxMatrixRefs]...),
			want:   want{refs: all},
		},
		{name: "a long text around the value", ref: strings.Repeat("a", maxMatrixRefLen) + "${{ matrix.v }}", combos: []map[string]string{{"v": "1"}}},
		{name: "more combinations than the budget", ref: "${{ matrix.v }}", combos: []map[string]string{{"v": "1"}, {"v": "1"}}, budget: 1},
		{name: "only empty values", ref: "${{ matrix.v }}", combos: []map[string]string{{"v": ""}}},
		{name: "no combination", ref: "node:${{ matrix.v }}"},
		{name: "a reference longer than maxMatrixRefLen", ref: "${{ matrix.v }}${{ matrix.v }}", combos: []map[string]string{{"v": strings.Repeat("a", maxMatrixRefLen/2+1)}}},
		{name: "more references than maxMatrixRefs", ref: "node:${{ matrix.v }}", combos: many},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.refs, expandMatrix(tt.ref, func() []map[string]string { return tt.combos }, budget(cmp.Or(tt.budget, 1000))))
		})
	}
}

func TestMatrixPath(t *testing.T) {
	t.Parallel()
	type want struct {
		path string
	}
	tests := []struct {
		name       string
		expression string
		want       want
	}{
		{name: "one key", expression: "${{ matrix.OS }}", want: want{"os"}},
		{name: "dots", expression: "${{ matrix.t.sub.tag }}", want: want{"t.sub.tag"}},
		{name: "brackets", expression: "${{ matrix['t'][ 'node-version' ] }}", want: want{"t.node-version"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, want{path: matrixPath(tt.expression)})
		})
	}
}

func TestFileCombinations(t *testing.T) {
	t.Parallel()
	type want struct {
		combos []map[string]string
	}
	tests := []struct {
		name     string
		strategy string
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
			name:     "a key with a dot, which isn't a value inside another",
			strategy: "matrix:\n  t: [{i.n: bun, i: {n: node}}]\n",
			want:     want{combos: []map[string]string{{"t.i.n": "node"}}},
		},
		{
			name:     "a value with a key that is no text",
			strategy: "matrix:\n  t: [{22: x, img: node}]\n",
			want:     want{combos: []map[string]string{{"t.22": "x", "t.img": "node"}}},
		},
		{
			name:     "exclude that writes a part of a value",
			strategy: "matrix:\n  t: [{n: old, img: node}, {n: new, img: bun}]\n  exclude:\n    - {t: {n: old}}\n",
			want:     want{combos: []map[string]string{{"t.n": "new", "t.img": "bun"}}},
		},
		{
			name:     "exclude and include with keys in another case",
			strategy: "matrix:\n  T: [{n: old}, {n: new}]\n  exclude:\n    - {t: {N: old}}\n  include:\n    - {t: {N: new}, X: 1}\n",
			want:     want{combos: []map[string]string{{"t.n": "new", "x": "1"}}},
		},
		{
			name:     "include that writes a part of a value, which keeps the rest",
			strategy: "matrix:\n  t: [{n: old, img: node}]\n  include:\n    - {t: {n: old}, x: 1}\n",
			want:     want{combos: []map[string]string{{"t.n": "old", "t.img": "node", "x": "1"}}},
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
			assert.Equal(t, tt.want.combos, (&File{}).combinations(strategy))
		})
	}
}

func budget(values int) func(yamldoc.Copies) bool {
	return func(c yamldoc.Copies) bool {
		values -= c.Values
		return values >= 0
	}
}

func TestInclude(t *testing.T) {
	t.Parallel()
	type want struct {
		combos []map[string]any
		ok     bool
	}
	tests := []struct {
		name    string
		combos  []map[string]any
		entries []map[string]any
		axes    map[string][]any
		budget  int
		want    want
	}{
		{
			name:    "merged into the combination it matches",
			combos:  []map[string]any{{"img": "node"}, {"img": "bun"}},
			entries: []map[string]any{{"img": "node", "tag": "latest"}},
			axes:    map[string][]any{"img": {"node", "bun"}},
			want:    want{combos: []map[string]any{{"img": "node", "tag": "latest"}, {"img": "bun"}}, ok: true},
		},
		{
			name:    "no axis key: merged into every combination",
			combos:  []map[string]any{{"img": "node"}, {"img": "bun"}},
			entries: []map[string]any{{"tag": "latest"}},
			axes:    map[string][]any{"img": {"node", "bun"}},
			want:    want{combos: []map[string]any{{"img": "node", "tag": "latest"}, {"img": "bun", "tag": "latest"}}, ok: true},
		},
		{
			name:    "matches nothing: added after the combinations",
			combos:  []map[string]any{{"img": "node"}},
			entries: []map[string]any{{"img": "deno"}},
			axes:    map[string][]any{"img": {"node", "bun"}},
			want:    want{combos: []map[string]any{{"img": "node"}, {"img": "deno"}}, ok: true},
		},
		{
			name:    "no combination: every entry is added",
			entries: []map[string]any{{"img": "a"}, {"img": "b"}},
			want:    want{combos: []map[string]any{{"img": "a"}, {"img": "b"}}, ok: true},
		},
		{
			name:   "no entry",
			combos: []map[string]any{{"img": "node"}},
			axes:   map[string][]any{"img": {"node", "bun"}},
			want:   want{combos: []map[string]any{{"img": "node"}}, ok: true},
		},
		{
			name:    "more copies than the budget",
			combos:  []map[string]any{{"img": "node"}, {"img": "bun"}},
			entries: []map[string]any{{"a": 1, "b": 2}},
			budget:  3,
		},
		{name: "more values in the entries of their own than the budget", entries: []map[string]any{{"a": 1, "b": 2}, {"a": 3, "b": 4}}, budget: 3},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, ok := include(tt.combos, tt.entries, tt.axes, budget(cmp.Or(tt.budget, 100)))
			assert.Equal(t, tt.want, want{combos: got, ok: ok})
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
		name string
		axes map[string][]any
		want want
	}{
		{name: "no axis", want: want{ok: true}},
		{
			name: "the last axis changes first",
			axes: map[string][]any{"a": {1, 2}, "b": {"x", "y"}, "c": {true}},
			want: want{combos: []map[string]any{
				{"a": 1, "b": "x", "c": true}, {"a": 1, "b": "y", "c": true}, {"a": 2, "b": "x", "c": true}, {"a": 2, "b": "y", "c": true},
			}, ok: true},
		},
		{name: "axis without a value: no combination", axes: map[string][]any{"a": {}, "b": {1}}, want: want{combos: []map[string]any{}, ok: true}},
		{name: "more combinations than maxMatrixJobs", axes: map[string][]any{"a": make([]any, maxMatrixJobs+1)}},
		{name: "more copies than the budget", axes: map[string][]any{"a": make([]any, 60), "b": {1}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, ok := product(tt.axes, budget(100))
			assert.Equal(t, tt.want, want{combos: got, ok: ok})
		})
	}
}

func TestSize(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		value any
		want  yamldoc.Copies
	}{
		{name: "one value", value: "a", want: yamldoc.Copies{Values: 1, Text: 2}},
		{name: "a list is shared, not copied", value: []any{1, 2}, want: yamldoc.Copies{Values: 1, Text: 2}},
		{name: "every value of a mapping, with the names that lead to it", value: map[string]any{"a": 1, "b": map[string]any{"c": 1, "d": 2}}, want: yamldoc.Copies{Values: 5, Text: 16}},
		{name: "an empty mapping is copied too", value: map[string]any{}, want: yamldoc.Copies{Values: 1, Text: 2}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, size(2, tt.value))
		})
	}
}

func TestFileSpend(t *testing.T) {
	t.Parallel()
	type want struct {
		allowed []bool
		over    int
	}
	tests := []struct {
		name  string
		spent []int
		want  want
	}{
		{name: "under the limit", spent: []int{100000, 100000}, want: want{allowed: []bool{true, true}}},
		{name: "the first line over the limit is kept", spent: []int{150000, 60000, 70000}, want: want{allowed: []bool{true, false, false}, over: 2}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var f File
			var allowed []bool
			for i, values := range tt.spent {
				allowed = append(allowed, f.spend(i+1, yamldoc.Copies{Values: values}))
			}
			assert.Equal(t, tt.want, want{allowed: allowed, over: f.over})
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
		want  want
	}{
		{name: "every key equal", entry: map[string]any{"img": "node", "v": 1}, want: want{match: true}},
		{name: "one key differs", entry: map[string]any{"img": "node", "v": 2}},
		{name: "key the combination doesn't have", entry: map[string]any{"tag": "x"}},
		{name: "same value, another type", entry: map[string]any{"v": "1"}, want: want{match: true}},
		{name: "empty entry", entry: map[string]any{}, want: want{match: true}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.match, matches(combo, tt.entry))
		})
	}
}

func TestLowerKeys(t *testing.T) {
	t.Parallel()
	type want struct {
		value any
	}
	tests := []struct {
		name  string
		value any
		want  want
	}{
		{name: "a text", value: "a", want: want{"a"}},
		{name: "keys of any type", value: map[any]any{22: "x", true: "y", "z": 1}, want: want{map[string]any{"22": "x", "true": "y", "z": 1}}},
		{name: "inside a mapping and a list", value: map[string]any{"A": []any{map[any]any{1: "x"}}}, want: want{map[string]any{"a": []any{map[string]any{"1": "x"}}}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, want{value: lowerKeys(tt.value)})
		})
	}
}

func TestHolds(t *testing.T) {
	t.Parallel()
	type want struct {
		holds bool
	}
	tests := []struct {
		name  string
		value any
		entry any
		want  want
	}{
		{name: "the same scalar", value: "a", entry: "a", want: want{true}},
		{name: "another scalar", value: "a", entry: "b"},
		{name: "a part of a mapping", value: map[string]any{"a": 1, "b": 2}, entry: map[string]any{"a": 1}, want: want{true}},
		{name: "a mapping with another value", value: map[string]any{"a": 1, "b": 2}, entry: map[string]any{"a": 2}},
		{name: "a mapping against a scalar", value: "a", entry: map[string]any{"a": 1}},
		{name: "the start of a list", value: []any{"a", "b"}, entry: []any{"a"}, want: want{true}},
		{name: "a list with another item", value: []any{"a", "b"}, entry: []any{"b"}},
		{name: "a longer list", value: []any{"a"}, entry: []any{"a", "b"}},
		{name: "a list against a scalar", value: "a", entry: []any{"a"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, want{holds: holds(tt.value, tt.entry)})
		})
	}
}

func TestEqual(t *testing.T) {
	t.Parallel()
	type want struct {
		equal bool
	}
	tests := []struct {
		name string
		a, b any
		want want
	}{
		{name: "texts in another case", a: "Windows", b: "windows", want: want{true}},
		{name: "two texts of the same number", a: "1.0", b: "1"},
		{name: "a text and a number", a: "22", b: 22, want: want{true}},
		{name: "a text that is no number", a: "x", b: 0},
		{name: "a value the combination doesn't have, and an empty text", a: nil, b: "", want: want{true}},
		{name: "true and one", a: true, b: 1, want: want{true}},
		{name: "a mapping and a number", a: map[string]any{}, b: 0},
		{name: "a value only known at run time", a: runtimeValue{}, b: "x"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, want{equal: equal(tt.a, tt.b)})
		})
	}
}

func TestNumber(t *testing.T) {
	t.Parallel()
	type want struct {
		number float64
		isNaN  bool
	}
	tests := []struct {
		name  string
		value any
		want  want
	}{
		{name: "nothing"},
		{name: "false", value: false},
		{name: "true", value: true, want: want{number: 1}},
		{name: "int", value: 3, want: want{number: 3}},
		{name: "int64", value: int64(3), want: want{number: 3}},
		{name: "uint64", value: uint64(3), want: want{number: 3}},
		{name: "float", value: 3.5, want: want{number: 3.5}},
		{name: "a blank text", value: " "},
		{name: "a number written as text", value: " 3.5 ", want: want{number: 3.5}},
		{name: "a text", value: "x", want: want{isNaN: true}},
		{name: "a text too long for a number", value: strings.Repeat("1", maxNumberLen+1), want: want{isNaN: true}},
		{name: "a list", value: []any{}, want: want{isNaN: true}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := number(tt.value)
			if tt.want.isNaN {
				assert.True(t, math.IsNaN(got))
				return
			}
			assert.InDelta(t, tt.want.number, got, 0)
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
