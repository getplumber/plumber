package gitlab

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
		routes map[string]route
		want   want
	}{
		{
			name:   "the default branch",
			token:  "t",
			routes: projectRoutes("", sha),
			want: want{error: assert.NoError, remote: git.Remote{
				URL: "https://gitlab.com/g/p.git", Commit: sha, Auth: git.Auth{User: "oauth2", Token: "t"},
			}},
		},
		{
			name: "no token",
			routes: map[string]route{
				projectPath:        {anonymous: true, body: `{"id": 1, "default_branch": "main"}`},
				commitPath("main"): {anonymous: true, body: `{"id": "` + sha + `"}`},
				graphqlPath:        {anonymous: true, body: `{"data": {"project": {"ciConfigPathOrDefault": ".gitlab-ci.yml"}}}`},
			},
			want: want{error: assert.NoError, remote: git.Remote{URL: "https://gitlab.com/g/p.git", Commit: sha, Auth: git.Auth{User: "oauth2"}}},
		},
		{name: "ref not resolved", token: "t", want: want{error: errorContains("project g/p not found, or the token can't read it")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("GITLAB_TOKEN", "")
			srv, _ := server(t, tt.routes)
			c := testClient(srv, &bytes.Buffer{}, "")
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
		{name: "after a session", session: true, want: want{log: "gitlab.com/g/p: 2 API requests sent"}},
		{name: "no request", want: want{log: "gitlab.com/g/p: 0 API requests sent"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv, _ := server(t, projectRoutes("", "abc"))
			var logs bytes.Buffer
			c := testClient(srv, &logs, "")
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
		{name: "from the host", want: "https://gitlab.example.com:8443/g/s/p.git"},
		{name: "set", clone: "file:///tmp/p", want: "file:///tmp/p"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c, err := New(zerolog.Nop(), "gitlab.example.com:8443", "g/s/p", "")
			require.NoError(t, err)
			c.CloneURL = tt.clone
			assert.Equal(t, tt.want, c.cloneURL())
		})
	}
}
