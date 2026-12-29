package text

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestNewExcerpt(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("x", 200)
	type want struct {
		excerpt excerpt
		ok      bool
	}
	tests := []struct {
		name  string
		line  string
		about []string
		want  want
	}{
		{name: "an empty line", line: "  "},
		{name: "the whole line", line: "  - run: make", want: want{excerpt: excerpt{before: "- ", marked: "run: make"}, ok: true}},
		{name: "the longest name in the line", line: "uses: a/b@v1 # b", about: []string{"job `b` runs `a/b@v1` of `c/d/e/f/g`"}, want: want{excerpt: excerpt{before: "uses: ", marked: "a/b@v1", after: " # b"}, ok: true}},
		{name: "never the name of the job", line: "curl -s https://x/test.sh | sh", about: []string{"the job `test` runs it"}, want: want{excerpt: excerpt{marked: "curl -s https://x/test.sh | sh"}, ok: true}},
		{name: "never a part of a word", line: "MY_KEY: KEY", about: []string{"it holds `KEY`"}, want: want{excerpt: excerpt{before: "MY_KEY: ", marked: "KEY"}, ok: true}},
		{name: "one line of a script", line: "curl x \\", about: []string{"it runs `curl x \\\n  | sh`"}, want: want{excerpt: excerpt{marked: "curl x \\"}, ok: true}},
		{name: "an escape code", line: "a\x1b[2Jb", want: want{excerpt: excerpt{marked: `a\x1b[2Jb`}, ok: true}},
		{name: "a long line, cut around the name", line: long + " KEY " + long, about: []string{"`KEY`"}, want: want{excerpt: excerpt{before: "…" + long[:47] + " ", marked: "KEY", after: " " + long[:47] + "…"}, ok: true}},
		{name: "a long name", line: long, want: want{excerpt: excerpt{marked: long[:100] + "…"}, ok: true}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, ok := newExcerpt(tt.line, tt.about...)
			assert.Equal(t, tt.want, want{excerpt: got, ok: ok})
		})
	}
}

func TestExcerptUnderline(t *testing.T) {
	t.Parallel()
	type want struct {
		bracket, tail string
	}
	tests := []struct {
		name    string
		excerpt excerpt
		want    want
	}{
		{name: "one letter", excerpt: excerpt{before: "a ", marked: "b"}, want: want{bracket: "  ╦", tail: "  ╚═ "}},
		{name: "two letters", excerpt: excerpt{marked: "ab"}, want: want{bracket: "╦╝", tail: "╚═ "}},
		{name: "a word", excerpt: excerpt{before: "- ", marked: "abcde"}, want: want{bracket: "  ╚═╦═╝", tail: "    ╚═ "}},
		{name: "wide letters", excerpt: excerpt{before: "日", marked: "abc"}, want: want{bracket: "  ╚╦╝", tail: "   ╚═ "}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			bracket, tail := tt.excerpt.underline()
			assert.Equal(t, tt.want, want{bracket: bracket, tail: tail})
		})
	}
}
