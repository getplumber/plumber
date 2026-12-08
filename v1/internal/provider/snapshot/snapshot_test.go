package snapshot

import (
	"io/fs"
	"testing"

	"github.com/stretchr/testify/assert"
)

func testSnapshot() *Snapshot {
	return &Snapshot{Commit: "abc", Files: map[string][]byte{
		".github/workflows/ci.yml":      []byte("a"),
		".github/workflows/release.yml": []byte("b"),
		".github/workflows/sub/x.yml":   []byte("c"),
		".github/dependabot.yml":        []byte("d"),
	}}
}

// isNotExist checks that err is fs.ErrNotExist.
func isNotExist(t assert.TestingT, err error, msgAndArgs ...any) bool {
	return assert.ErrorIs(t, err, fs.ErrNotExist, msgAndArgs...)
}

func TestSnapshotReadFile(t *testing.T) {
	t.Parallel()
	type want struct {
		error   assert.ErrorAssertionFunc
		content string
	}
	tests := []struct {
		name string
		file string
		want want
	}{
		{name: "file of the snapshot", file: ".github/workflows/ci.yml", want: want{error: assert.NoError, content: "a"}},
		{name: "missing file", file: "nope", want: want{error: isNotExist}},
		{name: "directory", file: ".github/workflows", want: want{error: isNotExist}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := testSnapshot().ReadFile(tt.file)
			tt.want.error(t, err)
			assert.Equal(t, tt.want.content, string(got))
		})
	}
}

func TestSnapshotReadDir(t *testing.T) {
	t.Parallel()
	type want struct {
		error assert.ErrorAssertionFunc
		files []string
	}
	tests := []struct {
		name    string
		dir     string
		pattern string
		want    want
	}{
		{
			name:    "files directly in the directory, sorted",
			dir:     ".github/workflows",
			pattern: "*.yml",
			want:    want{error: assert.NoError, files: []string{".github/workflows/ci.yml", ".github/workflows/release.yml"}},
		},
		{name: "no file matches", dir: ".github/workflows", pattern: "*.yaml", want: want{error: assert.NoError}},
		{name: "empty directory", dir: "docs", pattern: "*", want: want{error: assert.NoError}},
		{name: "bad pattern", dir: ".github/workflows", pattern: "[", want: want{error: assert.Error}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := testSnapshot().ReadDir(tt.dir, tt.pattern)
			tt.want.error(t, err)
			assert.Equal(t, tt.want.files, got)
		})
	}
}
