package model

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseLockfile(t *testing.T) {
	t.Parallel()
	type want struct {
		lockfile *Lockfile
		error    assert.ErrorAssertionFunc
	}
	tests := []struct {
		name string
		data string
		want want
	}{
		{name: "empty", want: want{lockfile: &Lockfile{Path: "mise.lock", Tools: map[string][]LockfileTool{}}, error: assert.NoError}},
		{name: "not TOML", data: "[", want: want{error: assert.Error}},
		{
			name: "entries with quoted platforms",
			data: `lockfile_version = 5

[[tools.age]]
version = "1.3.2"
backend = "aqua:FiloSottile/age"
specifiers = ["1", "latest"]

[tools.age."platforms.macos-arm64"]
url_api = "api"
provenance = "minisign"

[tools.age."platforms.linux-x64"]
url = "u"
checksum = "sha256:0"
provenance = { slsa = { url = "s" }, cosign = {} }

[[tools.age]]
version = "1.4.0"
unsupported_platforms = ["windows-x64"]

[[tools.nodejs]]
version = "24"
`,
			want: want{lockfile: &Lockfile{Path: "mise.lock", LockfileVersion: 5, LockfileVersionLine: 1, Tools: map[string][]LockfileTool{"age": {
				{
					Version: "1.3.2", Backend: "aqua:FiloSottile/age", Specifiers: []string{"1", "latest"}, Line: 3,
					Platforms: []Platform{
						{Name: "linux-x64", URL: "u", Checksum: "sha256:0", ProvenanceKinds: []string{"cosign", "slsa"}, Line: 12},
						{Name: "macos-arm64", URLAPI: "api", ProvenanceKinds: []string{"minisign"}, Line: 8},
					},
				},
				{Version: "1.4.0", UnsupportedPlatforms: []string{"windows-x64"}, Line: 17},
			}, "node": {{Version: "24", Line: 21}}}}, error: assert.NoError},
		},
		{
			name: "a table per tool with nested platforms, and values of the wrong type",
			data: `[tools.age]
version = 1
platforms.linux-x64 = { url = "u", provenance = "" }
platforms.other = 1

[tools]
jq = [1]
`,
			want: want{lockfile: &Lockfile{Path: "mise.lock", Tools: map[string][]LockfileTool{
				"age": {{Platforms: []Platform{{Name: "linux-x64", URL: "u", Line: 3}}, Line: 1}},
			}}, error: assert.NoError},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := ParseLockfile("mise.lock", []byte(tt.data))
			tt.want.error(t, err)
			assert.Equal(t, tt.want.lockfile, got)
		})
	}
}

func TestLockfileFind(t *testing.T) {
	t.Parallel()
	linux, mac := Platform{Name: "linux-x64"}, Platform{Name: "macos-arm64"}
	l := &Lockfile{Tools: map[string][]LockfileTool{"age": {
		{Version: "1", Specifiers: []string{"1"}, Platforms: []Platform{linux}, Line: 1},
		{Version: "2", Specifiers: []string{"2"}, Line: 5},
		{Version: "1", Specifiers: []string{"1"}, Platforms: []Platform{mac}, UnsupportedPlatforms: []string{"windows-x64"}, Line: 9},
	}, "node": {{Version: "24", Specifiers: []string{"24"}}}}}
	tests := []struct {
		name    string
		tool    string
		version string
		want    *LockfileTool
	}{
		{name: "no such tool", tool: "jq", version: "1"},
		{name: "no such version", tool: "age", version: "3"},
		{name: "a legacy name", tool: "core:nodejs", version: "24", want: &l.Tools["node"][0]},
		{name: "one entry", tool: "age", version: "2", want: &l.Tools["age"][1]},
		{
			name: "an entry per platform", tool: "age", version: "1",
			want: &LockfileTool{Version: "1", Specifiers: []string{"1"}, Platforms: []Platform{linux, mac}, UnsupportedPlatforms: []string{"windows-x64"}, Line: 1},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, l.Find(tt.tool, tt.version))
		})
	}
	require.Len(t, l.Tools["age"][0].Platforms, 1)
}
