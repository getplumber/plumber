package github

import (
	"io/fs"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
)

func TestReadLockfile(t *testing.T) {
	t.Parallel()
	type want struct {
		lockfile *model.Lockfile
		error    assert.ErrorAssertionFunc
	}
	tests := []struct {
		name  string
		files fstest.MapFS
		want  want
	}{
		{name: "none", want: want{error: assert.NoError}},
		{
			name:  "one",
			files: fstest.MapFS{model.LockfilePath: {Data: []byte("version: v0.0.3\ndependencies:\n  acme/a@v1: {}\n")}},
			want: want{
				lockfile: &model.Lockfile{Workflows: map[string]map[string]bool{}, Dependencies: map[string]bool{"acme/a@v1": true}},
				error:    assert.NoError,
			},
		},
		{
			name:  "one it can't parse",
			files: fstest.MapFS{model.LockfilePath: {Data: []byte("version: v9\n")}},
			want:  want{error: errorContains(`parse .github/workflows/actions.lock: unknown lockfile version "v9"`)},
		},
		{name: "a directory", files: fstest.MapFS{model.LockfilePath: {Mode: fs.ModeDir}}, want: want{error: assert.Error}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			lockfile, err := readLockfile(tt.files)
			tt.want.error(t, err)
			assert.Equal(t, tt.want.lockfile, lockfile)
		})
	}
}
