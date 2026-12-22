package gitlab

import (
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/assert"
)

func TestGlob(t *testing.T) {
	t.Parallel()
	files := fstest.MapFS{}
	for _, name := range []string{
		".git/ci/a.yml", "ci/a.yml", "ci/a.yaml", "ci/a/z.yml", "ci/x/y/c.yml", "other.yml",
		"ci/clone/.git/config", "ci/clone/d.yml", "ci/submodule/.git", "ci/submodule/e.yml",
	} {
		files[name] = &fstest.MapFile{}
	}
	tests := []struct {
		pattern string
		want    []string
	}{
		{pattern: "*.yml", want: []string{"other.yml"}},
		{pattern: "ci/*.yml", want: []string{"ci/a.yml"}},
		{pattern: "ci/*/z.yml", want: []string{"ci/a/z.yml"}},
		{pattern: "ci/**.yml", want: []string{"ci/a.yml", "ci/a/z.yml", "ci/x/y/c.yml"}},
		{pattern: "ci/**/*.yml", want: []string{"ci/a.yml", "ci/a/z.yml", "ci/x/y/c.yml"}},
		{pattern: "**/c.yml", want: []string{"ci/x/y/c.yml"}},
		{pattern: "ci/a.y?*"},
		{pattern: "gone/*.yml"},
	}
	for _, tt := range tests {
		t.Run(tt.pattern, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, glob(files, tt.pattern))
		})
	}
}
