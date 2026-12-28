package model

import (
	"testing"

	"github.com/stretchr/testify/assert"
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
		{name: "empty", want: want{lockfile: &Lockfile{Plumber: LockfileFacts{Path: "mise.lock"}, Tools: map[string][]LockfileTool{}}, error: assert.NoError}},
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
			want: want{lockfile: &Lockfile{Plumber: LockfileFacts{Path: "mise.lock", LockfileVersionLine: 1}, LockfileVersion: 5, Tools: map[string][]LockfileTool{"age": {
				{
					Version: "1.3.2", Backend: "aqua:FiloSottile/age", Specifiers: []string{"1", "latest"}, Plumber: LockfileToolFacts{Line: 3},
					Platforms: []Platform{
						{Name: "linux-x64", URL: "u", Checksum: "sha256:0", Plumber: PlatformFacts{ProvenanceKinds: []string{"cosign", "slsa"}, Line: 12}},
						{Name: "macos-arm64", URLAPI: "api", Plumber: PlatformFacts{ProvenanceKinds: []string{"minisign"}, Line: 8}},
					},
				},
				{Version: "1.4.0", UnsupportedPlatforms: []string{"windows-x64"}, Plumber: LockfileToolFacts{Line: 17}},
			}, "node": {{Version: "24", Plumber: LockfileToolFacts{Line: 21}}}}}, error: assert.NoError},
		},
		{
			name: "a table per tool with nested platforms, and values of the wrong type",
			data: `[tools.age]
version = 1
platforms.linux-x64 = { url = "u", provenance = "" }
platforms.other = 1

[tools]
jq = [1]

[tools.go.platforms.linux-x64]
additional_artifacts = [{ url = "a", url_api = "b" }, 1]

[conda-packages.linux-64]
ncurses = { url = "n" }
`,
			want: want{lockfile: &Lockfile{Plumber: LockfileFacts{Path: "mise.lock"}, Tools: map[string][]LockfileTool{
				"age": {{Platforms: []Platform{{Name: "linux-x64", URL: "u", Plumber: PlatformFacts{Line: 3}}}, Plumber: LockfileToolFacts{Line: 1}}},
				"go":  {{Platforms: []Platform{{Name: "linux-x64", AdditionalArtifacts: []Artifact{{URL: "a", URLAPI: "b"}}, Plumber: PlatformFacts{Line: 9}}}, Plumber: LockfileToolFacts{Line: 9}}},
			}, CondaPackages: []CondaPackage{{Platform: "linux-64", Name: "ncurses", URL: "n", Plumber: CondaPackageFacts{Line: 13}}}}, error: assert.NoError},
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
