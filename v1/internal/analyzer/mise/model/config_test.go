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
		{name: "empty", want: want{config: &Config{Plumber: ConfigFacts{Path: "mise.toml"}}}},
		{
			name: "tools, in every form",
			data: `[tools]
node = ["22", { version = "24" }]
"aqua:a/b[url=u]" = ["1", { version = ["2"], url = "v" }]
rust = { profile = "minimal" }
go = { version = 1.25, os = "linux" }
bun = { ref = "main", os = ["macos/arm64", "linux"] }
jq = "{{ env.JQ }}"
uv = " "
last.version = "1"
`,
			want: want{config: &Config{Plumber: ConfigFacts{Path: "mise.toml"}, Tools: []Tool{
				{Name: "aqua:a/b", Version: "1", Plumber: ToolFacts{Options: []Option{{Path: []string{"url"}, Value: "u", Line: 3}}, Line: 3}},
				{Name: "aqua:a/b", Version: "[2]", Plumber: ToolFacts{Unquoted: true, Options: []Option{{Path: []string{"url"}, Value: "u", Line: 3}, {Path: []string{"url"}, Value: "v", Line: 3}, {Path: []string{"version"}, Value: "2", Line: 3}}, Line: 3}},
				{Name: "bun", Ref: "main", OS: []string{"macos/arm64", "linux"}, Plumber: ToolFacts{Options: []Option{{Path: []string{"os"}, Value: "macos/arm64", Line: 6}, {Path: []string{"os"}, Value: "linux", Line: 6}, {Path: []string{"ref"}, Value: "main", Line: 6}}, Line: 6}},
				{Name: "go", Version: "1.25", Plumber: ToolFacts{Unquoted: true, Options: []Option{{Path: []string{"os"}, Value: "linux", Line: 5}}, Line: 5}, OS: []string{"linux"}},
				{Name: "jq", Version: "{{ env.JQ }}", Plumber: ToolFacts{Line: 7}},
				{Name: "last", Version: "1", Plumber: ToolFacts{Options: []Option{{Path: []string{"version"}, Value: "1", Line: 9}}, Line: 9}},
				{Name: "node", Version: "22", Plumber: ToolFacts{Line: 2}},
				{Name: "node", Version: "24", Plumber: ToolFacts{Options: []Option{{Path: []string{"version"}, Value: "24", Line: 2}}, Line: 2}},
				{Name: "rust", Plumber: ToolFacts{Options: []Option{{Path: []string{"profile"}, Value: "minimal", Line: 4}}, Line: 4}},
				{Name: "uv", Version: " ", Plumber: ToolFacts{Line: 8}},
			}}},
		},
		{
			name: "settings",
			data: "[settings]\nlockfile = false\nurl_replacements = { b = \"c\", a = \"d\", e = 1 }\n[monorepo]\nlockfile = true\n",
			want: want{config: &Config{Plumber: ConfigFacts{Path: "mise.toml"}, Settings: Settings{Lockfile: new(false), Plumber: SettingsFacts{LockfileLine: 2}, URLReplacements: []URLReplacement{{From: "a", To: "d", Line: 3}, {From: "b", To: "c", Line: 3}}}, Monorepo: Monorepo{Lockfile: true}}},
		},
		{name: "a byte order mark", data: "\ufeff[tools]\n", want: want{config: &Config{Plumber: ConfigFacts{Path: "mise.toml"}}}},
		{name: "not TOML", data: "[tools]\nnode = \n", want: want{error: "line 2: toml: "}},
		{
			name: "the locked mode without checksums",
			data: "[settings]\nlocked = true\nlocked_require_checksum = false\n",
			want: want{config: &Config{Plumber: ConfigFacts{Path: "mise.toml"}, Settings: Settings{Locked: new(false)}}},
		},
		{
			name: "the locked mode with the merge mode",
			data: "[settings]\nlocked = true\nlockfile_mode = \"merge\"\n",
			want: want{config: &Config{Plumber: ConfigFacts{Path: "mise.toml"}, Settings: Settings{Locked: new(false)}}},
		},
		{
			name: "the locked mode",
			data: "[settings]\nlocked = false\n[tool_config]\nlocked = true\n",
			want: want{config: &Config{Plumber: ConfigFacts{Path: "mise.toml"}, Settings: Settings{Locked: new(false)}, ToolConfig: ToolConfig{Locked: true}}},
		},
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
		"branch:main": {Version: "branch-main"}, "lts-iron": {Version: "lts-iron"},
	} {
		assert.Equal(t, want, tool.Request())
	}
}
