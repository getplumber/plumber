package glob

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCompile(t *testing.T) {
	t.Parallel()
	type want struct {
		error string
	}
	tests := []struct {
		pattern string
		want    want
	}{
		{pattern: "[abc", want: want{error: "unclosed character class"}},
		{pattern: "a[", want: want{error: "unclosed character class"}},
		{pattern: "[", want: want{error: "unclosed character class"}},
		{pattern: "[]", want: want{error: "unclosed character class"}},
		{pattern: "[!]", want: want{error: "unclosed character class"}},
		{pattern: "[^]", want: want{error: "unclosed character class"}},
		{pattern: `a\`, want: want{error: "trailing backslash"}},
		{pattern: `\`, want: want{error: "trailing backslash"}},
		{pattern: `[a]\`, want: want{error: "trailing backslash"}},
		{pattern: "[]]"},
		{pattern: "[!]]"},
		{pattern: `[\]`},
		{pattern: `\[`},
		{pattern: "]"},
		{pattern: "a]b"},
	}
	for _, tt := range tests {
		t.Run(tt.pattern, func(t *testing.T) {
			t.Parallel()
			_, err := Compile(tt.pattern)
			got := want{}
			if err != nil {
				got.error = err.Error()
			}
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestGlobMatch(t *testing.T) {
	t.Parallel()
	type want struct {
		match bool
	}
	tests := []struct {
		pattern, subject string
		want             want
	}{
		{"*gitleaks*", "gitleaks detect", want{true}},
		{"*gitleaks*", "docker.io/zricethezav/gitleaks", want{true}},
		{"*gitleaks*", "trufflehog filesystem .", want{false}},
		{"gitleaks", "gitleaks", want{true}},
		{"gitleaks", "gitleaks detect", want{false}},
		{"gitleaks", "run gitleaks", want{false}},
		{"*gitleaks*", "GITLEAKS detect", want{false}},
		{"Jobs/Secret-Detection*", "Jobs/Secret-Detection.gitlab-ci.yml", want{true}},
		{"*/secret-detection/*", "gitlab.com/components/secret-detection/secret-detection", want{true}},
		{"a*c", "a/b/c", want{true}},
		{"*", "", want{true}},
		{"*", "a/b", want{true}},
		{"", "", want{true}},
		{"", "a", want{false}},
		{"a?c", "abc", want{true}},
		{"a?c", "ac", want{false}},
		{"a?c", "abbc", want{false}},
		{"a?c", "a/c", want{true}},
		{"a?c", "aéc", want{true}},
		{"??", "é", want{false}},
		{"*é*", "café crème", want{true}},
		{"[a-z]x", "bx", want{true}},
		{"[a-z]x", "Bx", want{false}},
		{"[a-cx-z]", "y", want{true}},
		{"[a-cx-z]", "m", want{false}},
		{"[!a]b", "cb", want{true}},
		{"[!a]b", "ab", want{false}},
		{"[^a]b", "cb", want{true}},
		{"[^a]b", "ab", want{false}},
		{"[]a]", "]", want{true}},
		{"[]a]", "a", want{true}},
		{"[]a]", "b", want{false}},
		{"[!]a]", "]", want{false}},
		{"[!]a]", "b", want{true}},
		{"[-a]", "-", want{true}},
		{"[a-]", "-", want{true}},
		{"[é-ê]", "ê", want{true}},
		{`\*`, "*", want{true}},
		{`\*`, "a", want{false}},
		{`\?`, "a", want{false}},
		{`\[a]`, "[a]", want{true}},
		{`a\\b`, `a\b`, want{true}},
		{`\é`, "é", want{true}},
		{"*b*a*a*", "xbyaza", want{true}},
		{"*b*a*a*", "xbyaz", want{false}},
		{"*ggshield*secret*", "ggshield secret scan ci", want{true}},
		{"*ggshield*secret*", "ggshield scan ci", want{false}},
	}
	for _, tt := range tests {
		t.Run(tt.pattern+" "+tt.subject, func(t *testing.T) {
			t.Parallel()
			g, err := Compile(tt.pattern)
			require.NoError(t, err)
			assert.Equal(t, tt.want, want{match: g.Match(tt.subject)})
		})
	}
}

func TestGlobMatchIsBounded(t *testing.T) {
	t.Parallel()
	const size = 256 << 10
	tests := []struct {
		pattern, subject string
	}{
		{"*b*a*a*", strings.Repeat("a", size) + "b"},
		{"*ggshield*secret*", strings.Repeat("ggshield ", size/len("ggshield "))},
		{"*a*a*a*a*a*a*a*a*", strings.Repeat("b", size)},
	}
	for _, tt := range tests {
		t.Run(tt.pattern, func(t *testing.T) {
			t.Parallel()
			g, err := Compile(tt.pattern)
			require.NoError(t, err)
			start := time.Now()
			assert.False(t, g.Match(tt.subject))
			assert.Less(t, time.Since(start), 2*time.Second)
		})
	}
}
