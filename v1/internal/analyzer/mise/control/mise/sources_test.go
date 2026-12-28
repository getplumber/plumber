package mise

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/mise/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/model"
	"github.com/getplumber/plumber/v1/pkg/config/control"
	configmise "github.com/getplumber/plumber/v1/pkg/config/mise"
)

func TestSources(t *testing.T) {
	t.Parallel()
	replaced := read("mise.toml",
		model.Tool{Name: "age", Version: "1", Plumber: model.ToolFacts{Line: 2}},
		model.Tool{Name: "github:a/b", Version: "1", Plumber: model.ToolFacts{Options: []model.Option{{Path: []string{"url"}, Value: "u", Line: 4}}, Line: 3}},
	)
	replaced.Settings.URLReplacements = []model.URLReplacement{{From: "from", To: "to", Line: 7}}
	tests := []struct {
		name string
		cfg  configmise.Mise
		doc  document.Document
		want string
	}{
		{name: "nothing", want: `{"configs": [], "lockfiles": {}, "local_configs": [], "unread": [], "config": {
			"lockfile": false, "trusted_tools": [], "trusted_registries": null, "trusted_replacement": [], "trusted_options": [], "exempt_packages": [], "exempt_paths": []
		}}`},
		{
			name: "every setting",
			cfg: configmise.Mise{
				ExemptPackages: []string{"jq"}, ExemptPaths: []string{"a/**"}, Lockfile: configmise.Lockfile{Toggle: control.Toggle{Enabled: true}},
				Sources: configmise.Sources{TrustedTools: []string{"t"}, TrustedRegistries: &[]string{}, TrustedReplacement: []string{"r"}, TrustedOptions: []string{"o"}},
			},
			doc: document.Document{LocalConfigs: []string{"mise.local.toml"}, Unread: []document.UnreadFile{{Path: "a/mise.toml"}}},
			want: `{"configs": [], "lockfiles": {}, "local_configs": ["mise.local.toml"], "unread": ["a/mise.toml"], "config": {
				"lockfile": true, "trusted_tools": ["t"], "trusted_registries": [], "trusted_replacement": ["r"], "trusted_options": ["o"], "exempt_packages": ["jq"], "exempt_paths": ["a/**"]
			}}`,
		},
		{
			name: "where each tool comes from",
			doc: document.Document{
				Configs: []*document.Config{replaced, {Config: &model.Config{Plumber: model.ConfigFacts{Path: "a/mise.toml"}}, Unread: true}},
				Lockfiles: map[string]*model.Lockfile{"mise.lock": {
					Tools:         map[string][]model.LockfileTool{"age": {{Backend: "aqua:a/age", Specifiers: []string{"1"}, Plumber: model.LockfileToolFacts{Line: 5}}}},
					CondaPackages: []model.CondaPackage{{Platform: "linux-64", Name: "ncurses", URL: "n", Plumber: model.CondaPackageFacts{Line: 9}}},
				}},
			},
			want: `{"configs": [{
				"path": "mise.toml", "settings": [], "lockfile": {"path": "mise.lock", "known": true}, "url_replacements": [{"from": "from", "to": "to", "line": 7}],
				"tools": [
					{"name": "age", "line": 2, "entry": "age 1", "options": []},
					{"name": "github:a/b", "line": 3, "entry": "", "options": [{"path": ["url"], "urls": ["u"], "line": 4}]}
				]
			}], "lockfiles": {"mise.lock": {
				"entries": {"age 1": {"backends": [{"name": "aqua:a/age", "options": [], "line": 5}], "downloads": []}},
				"conda_packages": [{"name": "ncurses", "platform": "linux-64", "url": "n", "url_api": "", "line": 9}]
			}}, "local_configs": [], "unread": [], "config": {
				"lockfile": false, "trusted_tools": [], "trusted_registries": null, "trusted_replacement": [], "trusted_options": [], "exempt_packages": [], "exempt_paths": []
			}}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			input, err := Sources(&tt.cfg).Input(&tt.doc)
			require.NoError(t, err)
			got, err := json.Marshal(input)
			require.NoError(t, err)
			assert.JSONEq(t, tt.want, string(got))
		})
	}
}

func TestToolOptions(t *testing.T) {
	t.Parallel()
	got := toolOptions([]model.Option{
		{Path: []string{"url"}, Value: "https://a/{{ version }} b", Line: 1},
		{Path: []string{"install_env", "PIP_INDEX_URL"}, Value: "https://a https://b", Line: 2},
		{Path: []string{"uvx_args"}, Value: "--index a=https://b", Line: 3},
	})
	assert.Equal(t, []toolOption{
		{Path: []string{"url"}, URLs: []string{"https://a/{{ version }} b"}, Line: 1},
		{Path: []string{"install_env", "PIP_INDEX_URL"}, URLs: []string{"https://a", "https://b"}, Line: 2},
		{Path: []string{"uvx_args"}, URLs: []string{"https://b"}, Line: 3},
	}, got)
}

func TestSourceOf(t *testing.T) {
	t.Parallel()
	got := sourceOf("fd", []model.LockfileTool{
		{Backend: "github:a/fd[url=u]", Plumber: model.LockfileToolFacts{Line: 1}, Platforms: []model.Platform{{Name: "linux-x64", URL: "l", URLAPI: "api", AdditionalArtifacts: []model.Artifact{{URL: "extra"}}, Plumber: model.PlatformFacts{Line: 3}}}},
		{Plumber: model.LockfileToolFacts{Line: 9}},
	})
	assert.Equal(t, sourcedEntry{
		Backends:  []lockedBackend{{Name: "github:a/fd", Options: []toolOption{{Path: []string{"url"}, URLs: []string{"u"}, Line: 1}}, Line: 1}},
		Downloads: []download{{Name: "fd", Platform: "linux-x64", URL: "l", URLAPI: "api", Line: 3}, {Name: "fd", Platform: "linux-x64", URL: "extra", Line: 3}},
	}, got)
}

func TestListedURLs(t *testing.T) {
	t.Parallel()
	tests := []struct {
		value string
		want  []string
	}{
		{value: "", want: []string{""}},
		{value: "off", want: []string{"off"}},
		{value: "https://a.io,b.io|direct", want: []string{"https://a.io", "b.io", "direct"}},
		{value: "mine=https://a.io/x?y=z https://b.io", want: []string{"https://a.io/x?y=z", "https://b.io"}},
	}
	for _, tt := range tests {
		t.Run(tt.value, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, listedURLs(tt.value))
		})
	}
}

func TestArgumentURLs(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		arguments string
		want      []string
	}{
		{name: "none", arguments: "--include-deps -f --prerelease=allow", want: []string{}},
		{name: "after a space", arguments: "--index-url https://a.io/simple", want: []string{"https://a.io/simple"}},
		{name: "after an equals sign", arguments: "--pip-args=--index-url=https://a.io", want: []string{"https://a.io"}},
		{name: "in quotes, on a short flag", arguments: "--pip-args '-ihttps://a.io --no-cache-dir'", want: []string{"https://a.io"}},
		{name: "several", arguments: "--index a=https://a.io --find-links git+ssh://b.io/c", want: []string{"https://a.io", "git+ssh://b.io/c"}},
		{name: "another scheme", arguments: "--index-url weird://a", want: []string{"weird://a"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, argumentURLs(tt.arguments))
		})
	}
}
