package model

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIsConfig(t *testing.T) {
	t.Parallel()
	tests := []struct {
		path string
		want bool
	}{
		{path: "mise.toml", want: true},
		{path: ".mise.toml", want: true},
		{path: "mise.ci.toml", want: true},
		{path: "packages/api/mise.toml", want: true},
		{path: ".config/mise.toml", want: true},
		{path: ".config/mise/config.toml", want: true},
		{path: "a/.mise/config.ci.toml", want: true},
		{path: "mise/config.toml", want: true},
		{path: "mise/conf.d/tools.toml", want: true},
		{path: "mise/conf.d/a/b.toml", want: true},
		{path: "mise.local.toml", want: true},
		{path: "etc/conf.d/app/mise/conf.d/x.toml", want: true},
		{path: "mise.ci.local.toml"},
		{path: "config.toml"},
		{path: "app/config.toml"},
		{path: "conf.d/tools.toml"},
		{path: "app/conf.d/tools.toml"},
		{path: "mise/conf.d/tools.json"},
		{path: "mise.lock"},
		{path: ".tool-versions"},
		{path: "mise-tasks/build.toml"},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, IsConfig(tt.path))
		})
	}
}

func TestIsDir(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		want bool
	}{
		{name: "mise", want: true},
		{name: ".mise", want: true},
		{name: ".config", want: true},
		{name: "conf.d", want: true},
		{name: "config"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, IsDir(tt.name))
		})
	}
}

func TestConfigPatterns(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	git := func(args ...string) string {
		out, err := exec.CommandContext(t.Context(), "git", append([]string{"-C", dir}, args...)...).Output()
		require.NoError(t, err)
		return strings.TrimSpace(string(out))
	}
	git("init", "-q")
	require.NoError(t, os.WriteFile(filepath.Join(dir, ".gitignore"), []byte(strings.Join(ConfigPatterns, "\n")), 0o600))
	for _, p := range []string{
		"mise.toml", "a/b/.mise.toml", "a/mise.ci.toml", ".config/mise.toml", ".config/mise/config.toml", "a/.mise/config.ci.toml",
		"mise/config.toml", "mise/conf.d/tools.toml", "a/.config/mise/conf.d/b/c.local.toml",
	} {
		assert.True(t, IsConfig(p), p)
		assert.Equal(t, p, git("check-ignore", p), "the clone fetches it")
	}
}

func TestIsLocal(t *testing.T) {
	t.Parallel()
	tests := []struct {
		path string
		want bool
	}{
		{path: "a/mise.local.toml", want: true},
		{path: "mise/conf.d/x.local.toml", want: true},
		{path: "mise.toml"},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, IsLocal(tt.path))
		})
	}
}

func TestIsFile(t *testing.T) {
	t.Parallel()
	for p, want := range map[string]bool{"mise.toml": true, "mise.ci.local.toml": true, "a/.tool-versions": true, "mise.lock": false} {
		assert.Equal(t, want, IsFile(p), p)
	}
}

func TestLocate(t *testing.T) {
	t.Parallel()
	type want struct {
		location Location
		lockfile string
	}
	tests := []struct {
		config string
		want   want
	}{
		{config: "mise.toml", want: want{lockfile: "mise.lock"}},
		{config: "a/.mise.ci.toml", want: want{location: Location{Project: "a", Folder: "a", Environment: "ci"}, lockfile: "mise.ci.lock"}},
		{config: ".config/mise.toml", want: want{location: Location{Folder: ".config"}, lockfile: "mise.lock"}},
		{config: "a/.config/mise/config.toml", want: want{location: Location{Project: "a", Folder: "a/.config/mise"}, lockfile: "mise.lock"}},
		{config: ".config/.mise/config.toml", want: want{location: Location{Project: ".config", Folder: ".config/.mise"}, lockfile: "mise.lock"}},
		{config: "a/mise/conf.d/b/c.local.toml", want: want{location: Location{Project: "a", Folder: "a/mise"}, lockfile: "mise.lock"}},
	}
	for _, tt := range tests {
		t.Run(tt.config, func(t *testing.T) {
			t.Parallel()
			got, ok := Locate(tt.config)
			assert.True(t, ok)
			assert.Equal(t, tt.want, want{location: got, lockfile: got.LockfileName()})
		})
	}
}

func TestLocateFolderNamedMise(t *testing.T) {
	t.Parallel()
	for config, project := range map[string]string{
		"packages/mise/mise.toml": "packages/mise", ".mise/mise.toml": ".mise", "a/.config/mise/mise.toml": "a", "packages/mise/config.toml": "packages",
	} {
		got, ok := Locate(config)
		assert.True(t, ok)
		assert.Equal(t, project, got.Project, config)
	}
}

func TestFolderProject(t *testing.T) {
	t.Parallel()
	for dir, want := range map[string]string{".mise": "", "a/mise": "a", "a/.config": "a", "a/.config/mise/conf.d": "a", ".mise/conf.d": ""} {
		assert.Equal(t, want, FolderProject(dir), dir)
	}
}

func TestParents(t *testing.T) {
	t.Parallel()
	assert.Equal(t, []string{""}, Parents(""))
	assert.Equal(t, []string{"a/b", "a", ""}, Parents("a/b"))
}

func TestIsLockfile(t *testing.T) {
	t.Parallel()
	for p, want := range map[string]bool{"mise.lock": true, "a/mise.ci.lock": true, "yarn.lock": false, "mise.toml": false} {
		assert.Equal(t, want, IsLockfile(p), p)
	}
}

func TestLocationPrecedence(t *testing.T) {
	t.Parallel()
	order := []string{
		"a/mise/conf.d/deep/er/x.toml", "a/.config/mise/conf.d/x.local.toml", "a/.config/mise/config.toml", "a/.config/mise.toml", "a/.mise/config.toml",
		"a/mise/conf.d/x/mise.toml", "a/mise.toml", "a/.mise.toml", "a/.config/mise.local.toml", "a/mise.local.toml",
	}
	for i, config := range order[1:] {
		assert.Greater(t, Location{Project: "a"}.Precedence(config), Location{Project: "a"}.Precedence(order[i]), config)
	}
}
