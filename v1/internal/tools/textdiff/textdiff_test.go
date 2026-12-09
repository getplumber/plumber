package textdiff

import (
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestWrite(t *testing.T) {
	t.Parallel()
	type want struct {
		out string
	}
	tests := []struct {
		name     string
		old, cur string
		want     want
	}{
		{name: "nothing", want: want{out: "```diff\n```\n"}},
		{name: "one line changed", old: "a\nb\n", cur: "a\nc\n", want: want{out: "```diff\n  a\n- b\n+ c\n```\n"}},
		{name: "empty line kept, its trailing space trimmed", old: "\n", cur: "x\n", want: want{out: "```diff\n-\n+ x\n```\n"}},
		{
			name: "long run collapsed",
			old:  "1\n2\n3\n4\n5\n6\nold\n",
			cur:  "1\n2\n3\n4\n5\n6\nnew\n",
			want: want{out: "```diff\n  1\n  2\n… 2 unchanged lines\n  5\n  6\n- old\n+ new\n```\n"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var b strings.Builder
			Write(&b, tt.old, tt.cur)
			assert.Equal(t, tt.want.out, b.String())
		})
	}
}

func TestLines(t *testing.T) {
	t.Parallel()
	type want struct {
		lines []string // nil and empty differ
	}
	tests := []struct {
		name string
		s    string
		want want
	}{
		{name: "empty", s: "", want: want{lines: nil}},
		{name: "final newline", s: "a\nb\n", want: want{lines: []string{"a", "b"}}},
		{name: "no final newline", s: "a\nb", want: want{lines: []string{"a", "b"}}},
		{name: "empty lines kept", s: "a\n\n\n", want: want{lines: []string{"a", "", ""}}},
		{name: "one newline is one empty line", s: "\n", want: want{lines: []string{""}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.lines, lines(tt.s))
		})
	}
}

func TestDiffLines(t *testing.T) {
	t.Parallel()
	type want struct {
		diff []line
	}
	tests := []struct {
		name string
		a, b []string
		want want
	}{
		{name: "nothing"},
		{name: "equal", a: []string{"x"}, b: []string{"x"}, want: want{diff: []line{{' ', "x"}}}},
		{name: "added", a: nil, b: []string{"x"}, want: want{diff: []line{{'+', "x"}}}},
		{name: "removed", a: []string{"x"}, b: nil, want: want{diff: []line{{'-', "x"}}}},
		{
			name: "replaced in the middle",
			a:    []string{"a", "b", "c"},
			b:    []string{"a", "B", "c"},
			want: want{diff: []line{{' ', "a"}, {'-', "b"}, {'+', "B"}, {' ', "c"}}},
		},
		{
			name: "trailing lines",
			a:    []string{"a", "b"},
			b:    []string{"a", "c", "d"},
			want: want{diff: []line{{' ', "a"}, {'-', "b"}, {'+', "c"}, {'+', "d"}}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.diff, diffLines(tt.a, tt.b))
		})
	}
}

func TestCollapse(t *testing.T) {
	t.Parallel()
	same := func(n int) []line {
		return slices.Repeat([]line{{' ', "same"}}, n)
	}
	type want struct {
		diff []line
	}
	tests := []struct {
		name string
		diff []line
		want want
	}{
		{name: "nothing"},
		{name: "changes only", diff: []line{{'-', "a"}, {'+', "b"}}, want: want{diff: []line{{'-', "a"}, {'+', "b"}}}},
		{
			name: "run of 2*context+1 lines kept",
			diff: slices.Concat(same(2*context+1), []line{{'+', "new"}}),
			want: want{diff: slices.Concat(same(2*context+1), []line{{'+', "new"}})},
		},
		{
			name: "longer run collapsed to its first and last lines",
			diff: slices.Concat(same(7), []line{{'+', "new"}}),
			want: want{diff: slices.Concat(same(context), []line{{'…', "3 unchanged lines"}}, same(context), []line{{'+', "new"}})},
		},
		{
			name: "each run on its own",
			diff: slices.Concat(same(6), []line{{'-', "old"}}, same(6)),
			want: want{diff: slices.Concat(
				same(context), []line{{'…', "2 unchanged lines"}}, same(context),
				[]line{{'-', "old"}},
				same(context), []line{{'…', "2 unchanged lines"}}, same(context),
			)},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.diff, collapse(tt.diff))
		})
	}
}
