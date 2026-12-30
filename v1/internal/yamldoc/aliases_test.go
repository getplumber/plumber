package yamldoc

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestCopiesPlus(t *testing.T) {
	t.Parallel()
	assert.Equal(t, Copies{Values: 4, Text: 6}, Copies{Values: 1, Text: 2}.Plus(Copies{Values: 3, Text: 4}))
}

func TestCopiesOver(t *testing.T) {
	t.Parallel()
	limit := Copies{Values: 2, Text: 3}
	tests := []struct {
		name   string
		copies Copies
		want   bool
	}{
		{name: "at the limit", copies: limit},
		{name: "one value over", copies: Copies{Values: 3}, want: true},
		{name: "one byte over", copies: Copies{Text: 4}, want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, tt.copies.Over(limit))
		})
	}
}

func TestCopiesTooMany(t *testing.T) {
	t.Parallel()
	assert.False(t, Copies{Values: maxCopies, Text: maxCopiedText}.TooMany())
	assert.True(t, Copies{Values: maxCopies + 1}.TooMany())
}

func TestSize(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		yaml string
		want Copies
	}{
		{name: "a scalar", yaml: "abc", want: Copies{Values: 1, Text: 3}},
		{name: "a mapping, its aliases followed", yaml: "{a: &x [bc, d], e: *x}", want: Copies{Values: 9, Text: 8}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var doc yaml.Node
			require.NoError(t, yaml.Unmarshal([]byte(tt.yaml), &doc))
			assert.Equal(t, tt.want, Size(doc.Content[0]))
		})
	}
}

func TestCheckAliases(t *testing.T) {
	t.Parallel()
	type want struct {
		copied Copies
		loops  []Problem
		error  string
	}
	list := func(n int) string { return "x: &x [" + strings.Repeat("a, ", n) + "]\n" }
	tooMany := func(line string) string { return "line " + line + ": " + ErrTooManyCopies.Error() }
	loop := func(line int) []Problem { return []Problem{{Line: line, Message: aliasInItself}} }
	tests := []struct {
		name string
		src  string
		want want
	}{
		{name: "no alias, whatever the size", src: list(maxCopies + 1)},
		{name: "the values and the text of each alias", src: "x: &x {k: abc}\nb: *x\nc:\n  <<: *x\n", want: want{copied: Copies{Values: 6, Text: 8}}},
		{name: "at the limit, the list itself counted", src: list(maxCopies-1) + "b: *x\n", want: want{copied: Copies{Values: maxCopies, Text: maxCopies - 1}}},
		{name: "one value over the limit", src: list(maxCopies) + "b: *x\nc: *x\n", want: want{copied: Copies{Values: maxCopies + 1, Text: maxCopies}, error: tooMany("2")}},
		{
			name: "too much text",
			src:  "x: &x " + strings.Repeat("a", maxCopiedText/2) + "\nb: *x\nc: *x\nd: [*x]\n",
			want: want{copied: Copies{Values: 3, Text: maxCopiedText / 2 * 3}, error: tooMany("4")},
		},
		{name: "an alias in its own value", src: "a: &a\n  k: v\n  b: [*a]\n", want: want{loops: loop(3)}},
		{name: "a mapping that merges itself", src: "a: &a\n  <<: *a\n  k: v\n", want: want{loops: loop(2)}},
		{name: "many aliases in their own value, reported once", src: "a: &a [*a, *a,\n  *a]\n", want: want{loops: loop(1)}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var doc yaml.Node
			require.NoError(t, yaml.Unmarshal([]byte(tt.src), &doc))
			copied, loops, err := CheckAliases(&doc)
			got := want{copied: copied, loops: loops}
			if err != nil {
				got.error = err.Error()
				require.ErrorIs(t, err, ErrTooManyCopies)
			}
			assert.Equal(t, tt.want, got)
		})
	}
}
