//go:build cli && corpus

package corpus

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestOwnFindings(t *testing.T) {
	t.Parallel()
	type want struct {
		kept bool
	}
	tests := []struct {
		name string
		file string
		want want
	}{
		{name: "a file of the project", file: ".github/workflows/ci.yml", want: want{kept: true}},
		{name: "no file", want: want{kept: true}},
		{name: "a file of another repository", file: "https://github.com/acme/a/blob/v1/action.yml"},
		{name: "a file of another repository at a commit", file: "https://gitlab.com/acme/a/-/blob/ed142fd0673e97e23eac54620cfb913e5ce36c25/ci.yml"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.kept, len(ownFindings([]finding{{file: tt.file}})) == 1)
		})
	}
}

func TestReadSaved(t *testing.T) {
	t.Parallel()
	type want struct {
		keys  map[string]int
		error assert.ErrorAssertionFunc
	}
	keys := map[string]int{"exit": 1, `GH-A-1 "a: b" .github/workflows/ci.yml:3`: 2}
	path := filepath.Join(t.TempDir(), "github", "a.yaml")
	require.NoError(t, writeSaved(path, keys))
	tests := []struct {
		name string
		path string
		want want
	}{
		{name: "what writeSaved wrote", path: path, want: want{keys: keys, error: assert.NoError}},
		{name: "no file", path: path + "x", want: want{error: assert.Error}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := readSaved(tt.path)
			tt.want.error(t, err)
			assert.Equal(t, tt.want.keys, got)
		})
	}
}
