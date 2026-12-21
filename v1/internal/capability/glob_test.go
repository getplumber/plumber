package capability

import (
	"regexp"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRegexp(t *testing.T) {
	t.Parallel()
	type want struct {
		error       string
		matches     []string
		doesntMatch []string
	}
	tests := []struct {
		glob string
		want want
	}{
		{"*gitleaks*", want{matches: []string{"gitleaks detect", "docker.io/zricethezav/gitleaks", "a\ngitleaks"}, doesntMatch: []string{"GITLEAKS"}}},
		{"gitleaks", want{matches: []string{"gitleaks"}, doesntMatch: []string{"gitleaks detect", "run gitleaks", "gitleaks\n"}}},
		{"*", want{matches: []string{"", "a/b", ".x"}}},
		{"", want{matches: []string{""}, doesntMatch: []string{"a"}}},
		{"a?c", want{matches: []string{"abc", "a/c", "aéc"}, doesntMatch: []string{"ac", "abbc"}}},
		{"[a-cx-z]", want{matches: []string{"b", "y"}, doesntMatch: []string{"m", "B"}}},
		{"[!a]b", want{matches: []string{"cb"}, doesntMatch: []string{"ab"}}},
		{"[^a]b", want{matches: []string{"cb"}, doesntMatch: []string{"ab"}}},
		{"[]a]", want{matches: []string{"]", "a"}, doesntMatch: []string{"b"}}},
		{"[a-]", want{matches: []string{"-", "a"}}},
		{"corp[-0-9]*", want{matches: []string{"corp-1", "corp1", "corp-"}, doesntMatch: []string{"corpx", "corp"}}},
		{"[-A-Z]*", want{matches: []string{"-", "Bx"}, doesntMatch: []string{"b"}}},
		{"[!-a]", want{matches: []string{"b", "!"}, doesntMatch: []string{"-", "a"}}},
		{"corp[-._]*", want{matches: []string{"corp-x", "corp.x", "corp_x"}, doesntMatch: []string{"corpx"}}},
		{"[0-9-.]", want{matches: []string{"5", "-", "."}, doesntMatch: []string{"/", "a"}}},
		{"[a-z-0-9]", want{matches: []string{"b", "-", "5"}, doesntMatch: []string{"_"}}},
		{"[--9]", want{matches: []string{"-", ".", "9"}, doesntMatch: []string{","}}},
		{"[+--]", want{matches: []string{"+", ",", "-"}, doesntMatch: []string{"."}}},
		{"[]-a]", want{matches: []string{"]", "^", "a"}, doesntMatch: []string{"-", "b"}}},
		{`[a-z\-_]`, want{matches: []string{"b", `\`, "_"}, doesntMatch: []string{"-"}}},
		{`\[-0]`, want{matches: []string{"[-0]"}, doesntMatch: []string{"-", "0"}}},
		{"[-0", want{matches: []string{"[-0"}}},
		{`\*`, want{matches: []string{"*"}, doesntMatch: []string{"a"}}},
		{`a\\b`, want{matches: []string{`a\b`}}},
		{"${RUNNER_TAG}", want{matches: []string{"${RUNNER_TAG}"}, doesntMatch: []string{"$RUNNER_TAG"}}},
		{"{a,b}", want{matches: []string{"{a,b}"}, doesntMatch: []string{"a"}}},
		{"*.corp", want{matches: []string{"x.corp"}, doesntMatch: []string{"x-corp"}}},
		{"[ab", want{matches: []string{"[ab"}, doesntMatch: []string{"a"}}},
		{"[[:alpha:]]", want{matches: []string{"a]", ":]"}, doesntMatch: []string{"a", "b"}}},
		{`[\]]`, want{matches: []string{`\]`}, doesntMatch: []string{"]", `\`}}},
		{`corp[\-._]*`, want{matches: []string{"corp_a"}, doesntMatch: []string{"corp-a", "corp.a"}}},
		{"[!z-ab]", want{matches: []string{"a", "z"}, doesntMatch: []string{"b"}}},
		{"[z-a^b]", want{matches: []string{"^", "b"}, doesntMatch: []string{"a", "c"}}},
		{"[z-a]", want{error: "invalid range: z-a"}},
		{"[A--]", want{error: "error parsing regexp: invalid character class range: `A-\\-`"}},
		{`a\`, want{error: `\ at end of pattern`}},
	}
	for _, tt := range tests {
		t.Run(tt.glob, func(t *testing.T) {
			t.Parallel()
			expr, err := Regexp(tt.glob)
			if tt.want.error != "" {
				require.EqualError(t, err, tt.want.error)
				assert.Empty(t, expr)
				return
			}
			require.NoError(t, err)
			re := regexp.MustCompile(expr)
			for _, s := range tt.want.matches {
				assert.True(t, re.MatchString(s), "%q", s)
			}
			for _, s := range tt.want.doesntMatch {
				assert.False(t, re.MatchString(s), "%q", s)
			}
		})
	}
}

func TestEscapeClasses(t *testing.T) {
	t.Parallel()
	tests := []struct {
		glob, want string
	}{
		{"corp-*", "corp-*"},
		{"[-0-9]", `[\-0-9]`},
		{"[!-a]", `[!\-a]`},
		{`\[-0]`, `\[-0]`},
		{"[-0", "[-0"},
		{"[[a]", `[\[a]`},
		{"[z-ab]", "[b]"},
		{"[z-a!b]", `[\!b]`},
		{"[z-a]", "[z-a]"},
	}
	for _, tt := range tests {
		t.Run(tt.glob, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, escapeClasses(tt.glob))
		})
	}
}

func TestEscapeInClass(t *testing.T) {
	t.Parallel()
	tests := []struct {
		char, want string
	}{
		{"", ""},
		{"a", "a"},
		{"-", `\-`},
		{`\`, `\\`},
		{"[", `\[`},
		{"]", `\]`},
		{"!", `\!`},
		{"^", `\^`},
	}
	for _, tt := range tests {
		t.Run(tt.char, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, escapeInClass(tt.char))
		})
	}
}
