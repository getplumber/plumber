package github

import (
	"bytes"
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
		host   string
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
		{
			name:   "no token",
			routes: resolveRoutes("", sha),
			want:   want{error: assert.NoError, remote: git.Remote{URL: "https://github.com/o/r.git", Commit: sha, Auth: git.Auth{User: "x-access-token"}}},
		},
		{name: "no token on another host", host: "ghes.corp.io", want: want{error: errorContains("ghes.corp.io needs a token: export GITHUB_TOKEN or GH_TOKEN")}},
		{name: "ref not resolved", token: "t", want: want{error: errorContains("repository o/r not found, or the token can't read it")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("GITHUB_TOKEN", "")
			t.Setenv("GH_TOKEN", "")
			srv, got := server(t, tt.routes)
			c := testClient(srv, got, tt.host, "")
			c.Token = tt.token
			remote, err := c.Remote(t.Context())
			tt.want.error(t, err)
			assert.Equal(t, tt.want.remote, remote)
		})
	}
}

func TestClientClose(t *testing.T) {
	t.Parallel()
	type want struct {
		log string
	}
	tests := []struct {
		name    string
		session bool
		want    want
	}{
		{name: "after a session", session: true, want: want{log: "github.com/o/r: 1 API requests sent"}},
		{name: "no request", want: want{log: "github.com/o/r: 0 API requests sent"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv, got := server(t, resolveRoutes("", "abc"))
			var logs bytes.Buffer
			c := testClient(srv, got, "", "")
			c.log = zerolog.New(&logs)
			if tt.session {
				_, err := c.Session(t.Context())
				require.NoError(t, err)
			}
			require.NoError(t, c.Close())
			assert.Contains(t, logs.String(), `"level":"debug","message":"`+tt.want.log+`"`)
		})
	}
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
