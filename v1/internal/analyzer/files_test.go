package analyzer

import (
	"io/fs"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFound(t *testing.T) {
	t.Parallel()
	fsys := fstest.MapFS{"mise.local.toml": {}, ".config/mise/conf.d/a.toml": {}, "ci/[a].yml": {}}
	tests := []struct {
		name     string
		patterns []string
		want     bool
	}{
		{name: "glob", patterns: []string{"/x.toml", "mise.*.toml"}, want: true},
		{name: "a file named like a glob", patterns: []string{"/ci/[a].yml"}, want: true},
		{name: "directory", patterns: []string{"/.config/mise/"}, want: true},
		{name: "missing directory", patterns: []string{"/mise-tasks/"}},
		{name: "bad pattern", patterns: []string{"["}},
		{name: "no pattern"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, Found(fsys, tt.patterns...))
		})
	}
}

func TestNestedRepository(t *testing.T) {
	t.Parallel()
	entries, err := fs.ReadDir(fstest.MapFS{".git": {}, "a.yml": {}}, ".")
	require.NoError(t, err)
	assert.True(t, NestedRepository("vendor/lib", entries))
	assert.False(t, NestedRepository(".", entries), "the repository itself")
	assert.False(t, NestedRepository("vendor/lib", entries[1:]))
}

func TestExists(t *testing.T) {
	t.Parallel()
	fsys := fstest.MapFS{"a/b.yml": {}}
	assert.True(t, Exists(fsys, "x", "a"))
	assert.True(t, Exists(fsys, "a/b.yml"))
	assert.False(t, Exists(fsys, "x", "a/c"))
	assert.False(t, Exists(fsys))
}
