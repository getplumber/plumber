package model

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestParseLockfile(t *testing.T) {
	t.Parallel()
	type want struct {
		lockfile *Lockfile
		error    assert.ErrorAssertionFunc
	}
	fails := func(text string) want {
		return want{error: func(t assert.TestingT, err error, _ ...any) bool { return assert.ErrorContains(t, err, text) }}
	}
	tests := []struct {
		name string
		data []byte
		want want
	}{
		{
			name: "workflows and dependencies, without the path of an action",
			data: []byte("version: v0.0.3\nworkflows:\n  .github/workflows/ci.yml:\n    - Acme/CI/sub@v1\n  .github/workflows/empty.yml: []\ndependencies:\n  Acme/CI@v1:\n    ref: v1\n"),
			want: want{
				lockfile: &Lockfile{
					Workflows:    map[string]map[string]bool{".github/workflows/ci.yml": {"acme/ci@v1": true}, ".github/workflows/empty.yml": {}},
					Dependencies: map[string]bool{"acme/ci@v1": true},
				},
				error: assert.NoError,
			},
		},
		{
			name: "the version before",
			data: []byte("version: v0.0.2\n"),
			want: want{lockfile: &Lockfile{Workflows: map[string]map[string]bool{}, Dependencies: map[string]bool{}}, error: assert.NoError},
		},
		{name: "a version it doesn't know", data: []byte("version: v9\n"), want: fails(`unknown lockfile version "v9"`)},
		{name: "not YAML", data: []byte("a: [\n"), want: fails("yaml")},
		{name: "too large", data: bytes.Repeat([]byte("#"), maxLockfileBytes+1), want: fails("it is over 16 MiB")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			lockfile, err := ParseLockfile(tt.data)
			tt.want.error(t, err)
			assert.Equal(t, tt.want.lockfile, lockfile)
		})
	}
}

func TestLockfileKey(t *testing.T) {
	t.Parallel()
	type want struct {
		key string
	}
	tests := []struct {
		name string
		uses string
		want want
	}{
		{name: "a directory", uses: "Acme/CI/Sub@V1", want: want{key: "acme/ci@V1"}},
		{name: "a ref with an @", uses: "acme/ci@a@1", want: want{key: "acme/ci@a@1"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.key, LockfileKey(tt.uses))
		})
	}
}
