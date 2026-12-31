package gitlab

import (
	"io/fs"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
)

func TestTreeGlob(t *testing.T) {
	t.Parallel()
	files := fstest.MapFS{}
	for _, name := range []string{
		".git/ci/a.yml", "c.yml", "ci/a.yml", "ci/a.yaml", "ci/a/z.yml", "ci/x/y/c.yml", "other.yml",
		"ci/clone/.git/config", "ci/clone/d.yml", "ci/submodule/.git", "ci/submodule/e.yml",
	} {
		files[name] = &fstest.MapFile{}
	}
	tests := []struct {
		pattern string
		want    []string
	}{
		{pattern: "*.yml", want: []string{"c.yml", "other.yml"}},
		{pattern: "ci/*.yml", want: []string{"ci/a.yml"}},
		{pattern: "ci/*/z.yml", want: []string{"ci/a/z.yml"}},
		{pattern: "ci/**.yml", want: []string{"ci/a.yml", "ci/a/z.yml", "ci/x/y/c.yml"}},
		{pattern: "ci/**/*.yml", want: []string{"ci/a.yml", "ci/a/z.yml", "ci/x/y/c.yml"}},
		{pattern: "**/c.yml", want: []string{"c.yml", "ci/x/y/c.yml"}},
		{pattern: "ci/a.y?*"},
		{pattern: "gone/*.yml"},
	}
	for _, tt := range tests {
		t.Run(tt.pattern, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, newTree(files).glob(tt.pattern))
		})
	}
}

type countedFS struct {
	fs.FS

	reads map[string]int
}

func (c countedFS) ReadDir(name string) ([]fs.DirEntry, error) {
	c.reads[name]++
	return fs.ReadDir(c.FS, name)
}

func TestTreeFolder(t *testing.T) {
	t.Parallel()
	files := fstest.MapFS{"ci/a.yml": &fstest.MapFile{}, "ci/x/b.yml": &fstest.MapFile{}, "sub/.git": &fstest.MapFile{}, "sub/c.yml": &fstest.MapFile{}}
	c := countedFS{FS: files, reads: map[string]int{}}
	tree := newTree(c)
	for _, pattern := range []string{"**/*.yml", "ci/**/b.yml", "ci/*.yml", "sub/*.yml", "gone/*.yml", "gone/**"} {
		tree.glob(pattern)
	}
	assert.Equal(t, []string{"ci/a.yml"}, tree.found["ci/*.yml"])
	tree.found["ci/*.yml"] = []string{"read-before.yml"}
	assert.Equal(t, []string{"read-before.yml"}, tree.glob("ci/*.yml"), "a pattern is matched once")
	assert.Equal(t, folder{files: []string{"ci/a.yml"}, folders: []string{"ci/x"}}, tree.folder("ci"))
	assert.Equal(t, folder{}, tree.folder("sub"))
	assert.Equal(t, map[string]int{".": 1, "ci": 1, "ci/x": 1, "sub": 1, "gone": 1}, c.reads)
}

func TestTreeProblem(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		patterns []string
		want     *model.Problem
	}{
		{name: "as many names as the limit", patterns: []string{"*.yml", "*.yaml"}},
		{name: "more names than the limit", patterns: []string{"*.yml", "*.yaml", "a*"}, want: &model.Problem{File: "ci.yml", Message: tooManyWildcardNames}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tree := newTree(fstest.MapFS{"a.yml": {}, "x/b.yml": {}})
			tree.left = 6
			for _, pattern := range tt.patterns {
				tree.glob(pattern)
			}
			assert.Equal(t, tt.want, tree.problem("ci.yml"))
		})
	}
}
