package mise

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/mise/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/model"
	configmise "github.com/getplumber/plumber/v1/pkg/config/mise"
)

const noSettings = `{
	"require_checksums": false, "require_provenance": [], "trusted_provenance": ["slsa", "github-attestations", "cosign", "minisign"],
	"required_platforms": [], "minimum_lockfile_version": 0, "exempt_packages": [], "exempt_paths": []
}`

func TestLockfile(t *testing.T) {
	t.Parallel()
	node := model.Tool{Name: "node", Version: "24", Plumber: model.ToolFacts{Line: 2}}
	entry := model.LockfileTool{
		Version: "24.1.0", Backend: "core:node", Specifiers: []string{"24"}, UnsupportedPlatforms: []string{"windows-x64"}, Plumber: model.LockfileToolFacts{Line: 3},
		Platforms: []model.Platform{{Name: "linux-x64", URL: "u", URLAPI: "api", Checksum: "c", Plumber: model.PlatformFacts{ProvenanceKinds: []string{"slsa"}, Line: 5}}, {Name: "macos-arm64", URLAPI: "api", Plumber: model.PlatformFacts{Line: 7}}},
	}
	tests := []struct {
		name string
		cfg  configmise.Mise
		doc  document.Document
		want string
	}{
		{name: "nothing", want: `{"configs": [], "lockfiles": {}, "tool_versions": [], "local_configs": [], "config": ` + noSettings + `}`},
		{
			name: "every setting",
			cfg: configmise.Mise{
				ExemptPackages: []string{"jq"}, ExemptPaths: []string{"a/**"},
				Lockfile: configmise.Lockfile{
					RequireChecksums: true, RequireProvenance: []string{"aqua:*"}, TrustedProvenance: &[]string{},
					RequiredPlatforms: []string{"linux-x64"}, MinimumLockfileVersion: new(5),
				},
			},
			want: `{"configs": [], "lockfiles": {}, "tool_versions": [], "local_configs": [], "config": {
				"require_checksums": true, "require_provenance": ["aqua:*"], "trusted_provenance": [], "required_platforms": ["linux-x64"],
				"minimum_lockfile_version": 5, "exempt_packages": ["jq"], "exempt_paths": ["a/**"]
			}}`,
		},
		{
			name: "each tool with its entry, given once",
			doc: document.Document{
				Configs: []*document.Config{
					read("a/mise.toml", node),
					read("mise.toml", model.Tool{Name: "nodejs", Version: "24", OS: []string{"darwin/aarch64", "linux", "win/x86_64"}, Plumber: model.ToolFacts{Line: 2}}, model.Tool{Name: "jq", Version: "1", Plumber: model.ToolFacts{Unquoted: true, Line: 3}}),
				},
				Lockfiles: map[string]*model.Lockfile{
					"mise.lock": {Plumber: model.LockfileFacts{Path: "mise.lock", LockfileVersionLine: 1}, LockfileVersion: 5, Tools: map[string][]model.LockfileTool{"node": {entry}}},
				},
			},
			want: `{"configs": [
				{"path": "a/mise.toml", "settings": [], "lockfile": {"path": "mise.lock", "known": true}, "tools": [
					{"name": "node", "request": "24", "unquoted": false, "os": [], "line": 2, "entry": "node 24"}
				]},
				{"path": "mise.toml", "settings": [], "lockfile": {"path": "mise.lock", "known": true}, "tools": [
					{"name": "nodejs", "request": "24", "unquoted": false, "line": 2, "entry": "node 24",
						"os": [{"name": "macos", "arch": "arm64"}, {"name": "linux", "arch": ""}, {"name": "windows", "arch": "x64"}]},
					{"name": "jq", "request": "1", "unquoted": true, "os": [], "line": 3, "entry": ""}
				]}
			], "lockfiles": {"mise.lock": {"version": 5, "line": 1, "entries": {"node 24": {
				"name": "node", "version": "24.1.0", "backend": "core:node", "line": 3, "unsupported_platforms": ["windows-x64"], "platforms": [
					{"name": "linux-x64", "url": "u", "checksum": "c", "provenance": ["slsa"], "line": 5},
					{"name": "macos-arm64", "url": "api", "checksum": "", "provenance": [], "line": 7}
				]
			}}}}, "tool_versions": [], "local_configs": [], "config": ` + noSettings + `}`,
		},
		{
			name: "what turned lockfiles off, and files that can't be read",
			doc: document.Document{
				Configs: []*document.Config{
					{Config: &model.Config{Plumber: model.ConfigFacts{Path: "a/mise.toml"}}, Unread: true},
					{Config: &model.Config{Plumber: model.ConfigFacts{Path: "b/mise.toml"}}, Lockfile: document.Lockfile{Path: "b/mise.lock", Known: true, SetBy: []*document.Config{
						{Config: &model.Config{Plumber: model.ConfigFacts{Path: "mise.toml"}, Settings: model.Settings{Lockfile: new(false), Plumber: model.SettingsFacts{LockfileLine: 2}}}},
					}}},
				},
				LocalConfigs: []string{"mise.local.toml"},
				Unread:       []document.UnreadFile{{Path: "a/mise.toml"}, {Path: "b/mise.lock"}},
			},
			want: `{"configs": [
				{"path": "b/mise.toml", "tools": [], "settings": [{"path": "mise.toml", "lockfile": false, "line": 2}], "lockfile": {"path": "b/mise.lock", "known": false}}
			], "lockfiles": {}, "tool_versions": [], "local_configs": ["mise.local.toml"], "config": ` + noSettings + `}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			input, err := Lockfile(&tt.cfg).Input(&tt.doc)
			require.NoError(t, err)
			got, err := json.Marshal(input)
			require.NoError(t, err)
			assert.JSONEq(t, tt.want, string(got))
		})
	}
}

func TestAsdfFiles(t *testing.T) {
	t.Parallel()
	jq := model.Tool{Name: "jq", Plumber: model.ToolFacts{Line: 1}}
	got := asdfFiles(&document.Document{
		Configs:       []*document.Config{read("mise.toml", model.Tool{Name: "node"}), {Config: &model.Config{Plumber: model.ConfigFacts{Path: "a/mise.toml"}}, Location: model.Location{Project: "a"}, Unread: true}},
		UnreadFolders: []string{"b/.mise"},
		ToolVersions: []*model.ToolVersions{
			{Plumber: model.ToolVersionsFacts{Path: ".tool-versions"}, Tools: []model.Tool{{Name: "nodejs", Plumber: model.ToolFacts{Line: 1}}}},
			{Plumber: model.ToolVersionsFacts{Path: "a/.tool-versions"}, Tools: []model.Tool{jq}},
			{Plumber: model.ToolVersionsFacts{Path: "b/.tool-versions"}},
			{Plumber: model.ToolVersionsFacts{Path: "c/.tool-versions"}},
		},
	})
	none := map[string]any{}
	assert.Equal(t, []toolVersions{
		{Path: ".tool-versions", Known: true, Tools: []asdfTool{{Name: "nodejs", MiseName: "node", Line: 1}}, Declared: map[string]any{"node": struct{}{}}},
		{Path: "a/.tool-versions", Tools: []asdfTool{{Name: "jq", MiseName: "jq", Line: 1}}, Declared: none},
		{Path: "b/.tool-versions", Tools: []asdfTool{}, Declared: none},
		{Path: "c/.tool-versions", Known: true, Tools: []asdfTool{}, Declared: none},
	}, got)
}

func TestMergedEntry(t *testing.T) {
	t.Parallel()
	got := mergedEntry("age", []model.LockfileTool{
		{Version: "1", Backend: "b", Platforms: []model.Platform{{Name: "linux-x64", Plumber: model.PlatformFacts{Line: 2}}}, Plumber: model.LockfileToolFacts{Line: 1}},
		{Version: "2", Platforms: []model.Platform{{Name: "macos-arm64", Plumber: model.PlatformFacts{Line: 6}}}, UnsupportedPlatforms: []string{"windows-x64"}, Plumber: model.LockfileToolFacts{Line: 5}},
	})
	assert.Equal(t, entry{
		Name: "age", Version: "1", Backend: "b", Line: 1, UnsupportedPlatforms: []string{"windows-x64"},
		Platforms: []lockedPlatform{{Name: "linux-x64", Provenance: []string{}, Line: 2}, {Name: "macos-arm64", Provenance: []string{}, Line: 6}},
	}, got)
}

func TestSelectors(t *testing.T) {
	t.Parallel()
	assert.Equal(t, []osSelector{}, selectors(nil))
	assert.Equal(t, []osSelector{{Name: "macos", Arch: "arm64"}, {Name: "windows", Arch: "x64"}, {Name: "linux"}}, selectors([]string{"darwin/aarch64", "win/amd64", "linux"}))
}
