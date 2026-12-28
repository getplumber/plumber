package tomldoc

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const sample = `# a comment
lockfile_version = 5

[[tools.age]]
version = "1"

[tools.age."platforms.linux-x64"]
url = "u"

[[tools.age]]
version = "2"
platforms.macos-arm64 = { url = "v",
  checksum = "c" }

[tools]
node = [
  "22",
  "24", { version = "26" },
]
"aqua:a/b" = "1"
long = """
two
lines"""
last.version = "1"
`

func TestDocumentLine(t *testing.T) {
	t.Parallel()
	tests := []struct {
		path string
		want int
	}{
		{path: "lockfile_version", want: 2},
		{path: "tools", want: 4},
		{path: "tools age", want: 4},
		{path: "tools age 0", want: 4},
		{path: "tools age 0 version", want: 5},
		{path: "tools age 0 platforms.linux-x64", want: 7},
		{path: "tools age 1", want: 10},
		{path: "tools age 1 platforms macos-arm64", want: 12},
		{path: "tools age 1 platforms macos-arm64 checksum", want: 13},
		{path: "tools node", want: 16},
		{path: "tools node 1", want: 18},
		{path: "tools node 2 version", want: 18},
		{path: "tools aqua:a/b", want: 20},
		{path: "tools last version", want: 24},
		{path: "missing"},
	}
	for _, prefix := range []string{"", "\ufeff"} {
		d, err := Parse([]byte(prefix + sample))
		require.NoError(t, err)
		for _, tt := range tests {
			assert.Equal(t, tt.want, d.Line(strings.Fields(tt.path)...), tt.path)
		}
	}
}

func TestParse(t *testing.T) {
	t.Parallel()
	type want struct {
		values map[string]any
		error  string
	}
	tests := []struct {
		name string
		data string
		want want
	}{
		{name: "empty", want: want{values: map[string]any{}}},
		{name: "a key as long as allowed", data: strings.Repeat("a", maxKey) + " = 1", want: want{values: map[string]any{strings.Repeat("a", maxKey): int64(1)}}},
		{name: "a key too long", data: "a = 1\nb." + strings.Repeat("a", maxKey+1) + " = 1", want: want{error: "line 2: a key is longer than 1024 bytes"}},
		{name: "values", data: "a = 1\r\n[b]\r\nc = \"d\"\r\n", want: want{values: map[string]any{"a": int64(1), "b": map[string]any{"c": "d"}}}},
		{name: "not TOML", data: "[tools]\nnode = \n", want: want{error: "line 2: toml: "}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := Parse([]byte(tt.data))
			if tt.want.error != "" {
				require.ErrorContains(t, err, tt.want.error)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want.values, got.Values)
		})
	}
}

func TestSyntaxError(t *testing.T) {
	t.Parallel()
	assert.Equal(t, assert.AnError, syntaxError(assert.AnError))
}
