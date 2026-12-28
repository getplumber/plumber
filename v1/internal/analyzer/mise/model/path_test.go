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
