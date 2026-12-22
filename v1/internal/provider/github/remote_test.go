package github

import (
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/git"
)

func TestClientRemote(t *testing.T) {
	const sha = "0123456789abcdef0123456789abcdef01234567"
	type want struct {
		error  assert.ErrorAssertionFunc
		remote git.Remote
	}
	tests := []struct {
		name   string
		token  string
		routes map[string]route
		want   want
	}{
		{
			name:   "the default branch",
			token:  "t",
			routes: resolveRoutes("", sha),
			want: want{error: assert.NoError, remote: git.Remote{
				URL: "https://github.com/o/r.git", Commit: sha, Auth: git.Auth{User: "x-access-token", Token: "t"},
			}},
		},
		{name: "no token", want: want{error: errorContains("GitHub needs a token: export GITHUB_TOKEN or GH_TOKEN")}},
		{name: "ref not resolved", token: "t", want: want{error: errorContains("repository o/r not found, or the token can't read it")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("GITHUB_TOKEN", "")
			t.Setenv("GH_TOKEN", "")
			srv, got := server(t, tt.routes)
			c := testClient(srv, got, "", "o", "r", "")
			c.Token = tt.token
			remote, err := c.Remote(t.Context())
			tt.want.error(t, err)
			assert.Equal(t, tt.want.remote, remote)
		})
	}
}

func TestClientClose(t *testing.T) {
	t.Parallel()
	assert.NoError(t, (&Client{}).Close())
}

func TestClientCloneURL(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		clone string
		want  string
	}{
		{name: "from the host", want: "https://ghes.corp.io:8443/o/r.git"},
		{name: "set", clone: "file:///tmp/r", want: "file:///tmp/r"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c, err := New(zerolog.Nop(), "ghes.corp.io:8443", "o/r", "")
			require.NoError(t, err)
			c.CloneURL = tt.clone
			assert.Equal(t, tt.want, c.cloneURL())
		})
	}
}
