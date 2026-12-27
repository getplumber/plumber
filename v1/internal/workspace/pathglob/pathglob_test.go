package pathglob

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestExpand(t *testing.T) {
	t.Parallel()
	for pattern, want := range map[string]string{"a/*": "a/*", "**/a": "{**/,}a", "a/**/b/**": "a/{**/,}b/**", "a**/b": "a**/b"} {
		assert.Equal(t, want, Expand(pattern), pattern)
	}
}

func TestCompile(t *testing.T) {
	t.Parallel()
	type want struct {
		yes []string
		no  []string
	}
	tests := []struct {
		pattern string
		want    want
	}{
		{pattern: "**/tasks", want: want{yes: []string{"tasks", "a/tasks", "a/b/tasks"}, no: []string{"mytasks", "a/tasks/x"}}},
		{pattern: "a/**/*.toml", want: want{yes: []string{"a/x.toml", "a/b/c/x.toml"}, no: []string{"x.toml", "a/x"}}},
		{pattern: "a/*", want: want{yes: []string{"a/b"}, no: []string{"a/b/c"}}},
		{pattern: "**/a/**/b", want: want{yes: []string{"a/b", "x/a/y/z/b"}, no: []string{"ab"}}},
	}
	for _, tt := range tests {
		t.Run(tt.pattern, func(t *testing.T) {
			t.Parallel()
			match, err := Compile(tt.pattern)
			require.NoError(t, err)
			for _, p := range tt.want.yes {
				assert.True(t, match.Match(p), p)
			}
			for _, p := range tt.want.no {
				assert.False(t, match.Match(p), p)
			}
		})
	}
	_, err := Compile("[a")
	assert.Error(t, err)
}

func TestSplit(t *testing.T) {
	t.Parallel()
	for pattern, want := range map[string][2]string{
		"a/b": {"a/b", ""}, "a/b*/c": {"a", "b*/c"}, "*.toml": {"", "*.toml"}, ".": {".", ""},
		`a/\[id\]/b`: {"a/[id]/b", ""}, `\[a\]/x\*[b]/c`: {"[a]", `x\*[b]/c`}, `a\\*/b`: {"", `a\\*/b`},
	} {
		folder, rest := Split(pattern)
		assert.Equal(t, want, [2]string{folder, rest}, pattern)
	}
}

func TestJoin(t *testing.T) {
	t.Parallel()
	assert.Equal(t, `\[a\]/b/*`, Join("[a]/b", "*"))
	assert.Equal(t, "*", Join(".", "*"))
	assert.Equal(t, "a", Join("a", ""))
}

func TestBelow(t *testing.T) {
	t.Parallel()
	assert.Equal(t, []string{"**"}, Below("."))
	assert.Equal(t, []string{"{**/,}a", "{**/,}a/**"}, Below("**/a"))
}
