package dataflow

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestOutsideStrings(t *testing.T) {
	t.Parallel()
	type want struct {
		outside []bool
	}
	tests := []struct {
		name   string
		script string
		want   want
	}{
		{name: "in the code", script: "const t = ${{ a }}", want: want{outside: []bool{true}}},
		{name: "in quotes", script: "f('${{ a }}', \"${{ b }}\", `${{ c }}`, ${{ d }})", want: want{outside: []bool{false, false, false, true}}},
		{name: "after a quote that is escaped", script: `f('it\'s ${{ a }}')`, want: want{outside: []bool{false}}},
		{name: "in the code of a template", script: "`x ${ f({a: ${{ a }}}) } ${{ b }}` + ${{ c }}", want: want{outside: []bool{true, false, true}}},
		{name: "in comments", script: "// ${{ a }}\n${{ b }} /* it's ${{ c }} */ ${{ d }}", want: want{outside: []bool{false, true, false, true}}},
		{name: "after a quote left open", script: "'\n${{ a }}", want: want{outside: []bool{true}}},
		{name: "after a regex with quotes", script: "s.replace(/`/g, '').split(/[/`]\\/'/) + `${{ a }}` + ${{ b }}", want: want{outside: []bool{false, true}}},
		{name: "after a regex that a word starts", script: "return /`/.test(s) + ${{ a }}", want: want{outside: []bool{true}}},
		{name: "after a bracket in a class of a regex", script: "f(/[[`/]/) + `${{ a }}`", want: want{outside: []bool{false}}},
		{name: "after a division of a counter", script: "n = i++ / 2, m = `\n${{ a }}`", want: want{outside: []bool{false}}},
		{name: "in a regex", script: "f(/${{ a }}/)", want: want{outside: []bool{false}}},
		{name: "after a division", script: "a[0] / b / 2 + (c) / 2 / ${{ a }} / 2 + `${{ b }}`", want: want{outside: []bool{true, false}}},
		{name: "after a slash that can be both", script: "if (a) /`/.test(b)\n${{ a }}", want: want{outside: []bool{false}}},
		{name: "after a slash that can hide a comment", script: "if (a) /\\//.test(b) && f(`\n${{ a }}`)", want: want{outside: []bool{false}}},
		{name: "after a division and a comment", script: "n = (a + b) / 2 // half\nm = (c) / 2 / 3 /* https://x.io/y */\n${{ a }}", want: want{outside: []bool{true}}},
		{name: "after a regex that follows a comment", script: "// ${{ a }}\n/`/.test(b); f(`${{ c }}`)", want: want{outside: []bool{false, false}}},
		{name: "too long to read", script: "${{ a }}" + strings.Repeat(" ", maxScriptLen), want: want{outside: []bool{false}}},
		{name: "after a brace too many", script: "} ${{ a }}", want: want{outside: []bool{true}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.outside, outsideStrings(tt.script))
		})
	}
}
