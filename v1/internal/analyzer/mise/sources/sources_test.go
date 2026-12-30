package sources

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/analyzer/mise/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/misetest"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/policyinput"
)

func TestSourced(t *testing.T) {
	t.Parallel()
	configs, lockfiles := sourced(&document.Document{
		Configs: []*document.Config{
			misetest.Config("mise.toml",
				model.Tool{Name: "age", Version: "1", Plumber: model.ToolFacts{Line: 2}},
				model.Tool{Name: "github:a/b", Version: "1", Plumber: model.ToolFacts{Options: []model.Option{{Path: []string{"url"}, Value: "u", Line: 4}}, Line: 3}},
			),
			misetest.Unread("a/mise.toml"),
		},
		Lockfiles: map[string]*model.Lockfile{"mise.lock": {
			Tools:         map[string][]model.LockfileTool{"age": {{Backend: "aqua:a/age", Specifiers: []string{"1"}, Plumber: model.LockfileToolFacts{Line: 5}}}},
			CondaPackages: []model.CondaPackage{{Platform: "linux-64", Name: "ncurses", URL: "n", Plumber: model.CondaPackageFacts{Line: 9}}},
		}},
	})
	assert.Equal(t, []sourcedConfig{{
		Path: "mise.toml", Lockfile: policyinput.PairedLockfile{Path: "mise.lock", Known: true}, Settings: []policyinput.SetBy{},
		Tools: []sourcedTool{
			{Name: "age", Entry: "age 1", Options: []toolOption{}, Line: 2},
			{Name: "github:a/b", Options: []toolOption{{Path: []string{"url"}, URLs: []string{"u"}, Line: 4}}, Line: 3},
		},
	}}, configs)
	assert.Equal(t, map[string]sourcedLockfile{"mise.lock": {
		Entries:       map[string]sourcedEntry{"age 1": {Backends: []lockedBackend{{Name: "aqua:a/age", Options: []toolOption{}, Line: 5}}, Downloads: []download{}}},
		CondaPackages: []download{{Name: "ncurses", Platform: "linux-64", URL: "n", Line: 9}},
	}}, lockfiles)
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
