package model

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestParseConfig(t *testing.T) {
	t.Parallel()
	type want struct {
		config *Config
		error  string
	}
	tests := []struct {
		name string
		data string
		want want
	}{
		{name: "empty", want: want{config: &Config{Path: "mise.toml"}}},
		{
			name: "tools, in every form",
			data: `[tools]
node = ["22", { version = "24" }]
"aqua:a/b[url=u]" = "1"
rust = { profile = "minimal" }
go = { version = 1.25, os = "linux" }
bun = { ref = "main", os = ["macos/arm64", "linux"] }
jq = "{{ env.JQ }}"
uv = " "
last.version = "1"
`,
			want: want{config: &Config{Path: "mise.toml", Tools: []Tool{
				{Name: "aqua:a/b", Version: "1", Line: 3},
				{Name: "bun", Ref: "main", OS: []string{"macos/arm64", "linux"}, Line: 6},
				{Name: "go", Version: "1.25", Unquoted: true, OS: []string{"linux"}, Line: 5},
				{Name: "jq", Version: "{{ env.JQ }}", Line: 7},
				{Name: "last", Version: "1", Line: 9},
				{Name: "node", Version: "22", Line: 2},
				{Name: "node", Version: "24", Line: 2},
				{Name: "rust", Line: 4},
				{Name: "uv", Version: " ", Line: 8},
			}}},
		},
		{
			name: "settings",
			data: "[settings]\nlockfile = false\n[monorepo]\nlockfile = true\n",
			want: want{config: &Config{Path: "mise.toml", Settings: Settings{Lockfile: new(false), LockfileLine: 2}, Monorepo: Monorepo{Lockfile: true}}},
		},
		{name: "a byte order mark", data: "\ufeff[tools]\n", want: want{config: &Config{Path: "mise.toml"}}},
		{name: "not TOML", data: "[tools]\nnode = \n", want: want{error: "line 2: toml: "}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := ParseConfig("mise.toml", []byte(tt.data))
			assert.Equal(t, tt.want.config, got)
			if tt.want.error == "" {
				assert.NoError(t, err)
				return
			}
			assert.ErrorContains(t, err, tt.want.error)
		})
	}
}

func TestToolRequest(t *testing.T) {
	t.Parallel()
	for want, tool := range map[string]Tool{
		"": {}, "24": {Version: "24"}, "path:./node": {Path: "./node"}, "prefix:20": {Prefix: "20"}, "ref:main": {Ref: "main"},
	} {
		assert.Equal(t, want, tool.Request())
	}
}
