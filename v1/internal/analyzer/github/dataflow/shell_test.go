package dataflow

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestParseScript(t *testing.T) {
	t.Parallel()
	lit := func(s string) []piece { return []piece{{literal: s}} }
	type want struct {
		outputs     []output
		assignments map[string][]assignment
		limit       string
	}
	tests := []struct {
		name string
		run  string
		want want
	}{
		{
			name: "an assignment and an output",
			run:  "V=a\r\necho \"x=$V-${{ y }}\" >> $GITHUB_OUTPUT",
			want: want{
				outputs:     []output{{name: "x", value: []piece{{variable: "V"}, {literal: "-"}, {expression: "${{ y }}"}}}},
				assignments: map[string][]assignment{"V": {{value: lit("a")}}},
			},
		},
		{name: "no output written", run: "V=a"},
		{name: "another shell", run: "if ($x) { \"a=b\" >> $env:GITHUB_OUTPUT"},
		{name: "too long", run: "echo x=y >> $GITHUB_OUTPUT\n" + strings.Repeat("#", maxScriptLen), want: want{limit: "is longer than 64 KB"}},
		{name: "too long, with no output", run: strings.Repeat("#", maxScriptLen+1)},
		{name: "standard error", run: "echo x=y 2>> $GITHUB_OUTPUT"},
		{name: "another file", run: "{ echo x=y > log; } >> $GITHUB_OUTPUT"},
		{name: "over an existing file", run: "echo x=y >| $GITHUB_OUTPUT", want: want{outputs: []output{{name: "x", value: lit("y")}}}},
		{name: "in a function", run: "f() { echo x=y >> $GITHUB_OUTPUT; }", want: want{outputs: []output{{name: "x", value: lit("y")}}}},
		{name: "timed", run: "time echo x=y >> $GITHUB_OUTPUT\ntime", want: want{outputs: []output{{name: "x", value: lit("y")}}}},
		{name: "here-string", run: "cat <<< x=y >> $GITHUB_OUTPUT", want: want{outputs: []output{{name: "x", value: lit("y")}}}},
		{name: "tee with a heredoc", run: "tee -a $GITHUB_OUTPUT <<EOF\nx=y\nEOF", want: want{outputs: []output{{name: "x", value: lit("y")}}}},
		{name: "piped to another command", run: "echo x=y | sort >> $GITHUB_OUTPUT"},
		{name: "piped to a block", run: "echo x=y | { cat; } >> $GITHUB_OUTPUT"},
		{name: "elif and else", run: "if a; then :; elif b; then echo x=1 >> $GITHUB_OUTPUT; else echo x=2 >> $GITHUB_OUTPUT; fi", want: want{outputs: []output{{name: "x", value: lit("1")}, {name: "x", value: lit("2")}}}},
		{name: "C-style loop", run: "for ((i=0;i<2;i++)); do echo x=y >> $GITHUB_OUTPUT; done", want: want{outputs: []output{{name: "x", value: lit("y")}}}},
		{
			name: "variables the command line sets",
			run:  "read -r A\nexport B=b C\nD+=d\nE=(a b)\necho x >> $GITHUB_OUTPUT",
			want: want{assignments: map[string][]assignment{"-r": {{}}, "A": {{}}, "B": {{value: lit("b")}}, "D": {{value: lit("d"), conditional: true}}, "E": {{}}}},
		},
		{
			name: "expansions",
			run:  "echo x=${#A}${!B}${C:+c}${D:=d}${E%/*}$'\\t'\"\\$F\" >> $GITHUB_OUTPUT",
			want: want{outputs: []output{{name: "x", value: []piece{
				{}, {}, {literal: "c"}, {variable: "D"}, {literal: "d"}, {variable: "E"}, {literal: "\t$F"},
			}}}},
		},
		{name: "a placeholder in the script", run: "echo x=__plumber_expr_7__ >> $GITHUB_OUTPUT", want: want{outputs: []output{{name: "x", value: lit("__plumber_expr_7__")}}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if tt.want.assignments == nil {
				tt.want.assignments = map[string][]assignment{}
			}
			got := parseScript(tt.run)
			assignments := map[string][]assignment{}
			for name, list := range got.assignments {
				for _, a := range list {
					assignments[name] = append(assignments[name], assignment{value: a.value, conditional: a.conditional})
				}
			}
			assert.Equal(t, tt.want, want{outputs: got.outputs, assignments: assignments, limit: got.limit})
		})
	}
}

func TestEcho(t *testing.T) {
	t.Parallel()
	type want struct {
		pieces []piece
	}
	tests := []struct {
		name string
		args [][]piece
		want want
	}{
		{name: "words", args: [][]piece{{{literal: "a"}}, {{variable: "B"}}}, want: want{pieces: []piece{{literal: "a"}, {literal: " "}, {variable: "B"}, {literal: "\n"}}}},
		{name: "-n and -e", args: [][]piece{{{literal: "-ne"}}, {{literal: `a\nb`}}}, want: want{pieces: []piece{{literal: "a\nb"}}}},
		{name: "not an option", args: [][]piece{{{literal: "-x"}}}, want: want{pieces: []piece{{literal: "-x"}, {literal: "\n"}}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.pieces, echo(tt.args))
		})
	}
}

func TestPrintf(t *testing.T) {
	t.Parallel()
	type want struct {
		pieces  []piece
		stopped bool
	}
	tests := []struct {
		name string
		args [][]piece
		want want
	}{
		{name: "nothing"},
		{name: "a verb and a percent sign", args: [][]piece{{{literal: `100%% %s\n`}}, {{variable: "A"}}}, want: want{pieces: []piece{{literal: "100"}, {literal: "%"}, {literal: " "}, {variable: "A"}, {literal: "\n"}}}},
		{name: "a verb with no value", args: [][]piece{{{literal: "a%s"}}}, want: want{pieces: []piece{{literal: "a"}}}},
		{name: "a variable as the format", args: [][]piece{{{variable: "F"}}, {{literal: "a"}}}, want: want{pieces: []piece{{variable: "F"}}}},
		{name: "a format repeated past the limit", args: append([][]piece{{{literal: strings.Repeat("a", maxScriptLen) + "b"}, {literal: "%s"}}}, make([][]piece, 2)...), want: want{pieces: []piece{{literal: strings.Repeat("a", maxScriptLen) + "b"}}, stopped: true}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			pieces, complete := printf(tt.args)
			assert.Equal(t, tt.want, want{pieces: pieces, stopped: !complete})
		})
	}
}
