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
		{`\*`, want{matches: []string{"*"}, doesntMatch: []string{"a"}}},
		{`a\\b`, want{matches: []string{`a\b`}}},
		{"${RUNNER_TAG}", want{matches: []string{"${RUNNER_TAG}"}, doesntMatch: []string{"$RUNNER_TAG"}}},
		{"{a,b}", want{matches: []string{"{a,b}"}, doesntMatch: []string{"a"}}},
		{"*.corp", want{matches: []string{"x.corp"}, doesntMatch: []string{"x-corp"}}},
		{"[ab", want{matches: []string{"[ab"}, doesntMatch: []string{"a"}}},
		{"[[:alpha:]]", want{matches: []string{"a"}, doesntMatch: []string{"1", ":]"}}},
		{`[\]]`, want{matches: []string{"]"}, doesntMatch: []string{`\`, `\]`}}},
		{"[z-a]", want{error: "invalid range: z-a"}},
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
