package gitlab

import (
	"bytes"
	"cmp"
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func write(t *testing.T, w http.ResponseWriter, body string) {
	t.Helper()
	_, err := w.Write([]byte(body))
	assert.NoError(t, err)
}

type route struct {
	status int
	body   string
}

type requests struct {
	mu   sync.Mutex
	list []string
}

func (r *requests) get() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.list
}

func server(t *testing.T, routes map[string]route) (*httptest.Server, *requests) {
	t.Helper()
	got := &requests{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := r.URL.EscapedPath()
		if r.URL.RawQuery != "" {
			key += "?" + r.URL.RawQuery
		}
		got.mu.Lock()
		got.list = append(got.list, key)
		got.mu.Unlock()
		assert.Equal(t, "t", r.Header.Get("Private-Token"))
		rt, ok := routes[key]
		if !ok {
			rt = route{status: http.StatusNotFound, body: `{"message": "404 Not Found"}`}
		}
		w.WriteHeader(cmp.Or(rt.status, http.StatusOK))
		write(t, w, rt.body)
	}))
	t.Cleanup(srv.Close)
	return srv, got
}

const (
	projectPath = "/api/v4/projects/g%2Fp"
	ciPath      = projectPath + "/repository/files/%2Egitlab-ci%2Eyml/raw?ref=abc"
)

func commitPath(ref string) string { return projectPath + "/repository/commits/" + ref }

func projectRoutes(ref string, ci *string) map[string]route {
	routes := map[string]route{
		projectPath:                     {body: `{"id": 1, "default_branch": "main"}`},
		commitPath(cmp.Or(ref, "main")): {body: `{"id": "abc"}`},
	}
	if ci != nil {
		routes[ciPath] = route{body: *ci}
	}
	return routes
}

func with(routes map[string]route, key string, r route) map[string]route {
	routes[key] = r
	return routes
}

func testClient(srv *httptest.Server, logs *bytes.Buffer, ref string) *Client {
	return &Client{
		log: zerolog.New(logs), URL: srv.URL, Token: "t", HTTP: srv.Client(),
		host: "gitlab.com", path: "g/p", ref: ref,
	}
}

func TestNewClient(t *testing.T) {
	t.Parallel()
	type want struct {
		client *Client
	}
	tests := []struct {
		name string
		host string
		ref  string
		want want
	}{
		{
			name: "gitlab.com, ref", host: "gitlab.com", ref: "main",
			want: want{client: &Client{log: zerolog.Nop(), URL: "https://gitlab.com", host: "gitlab.com", path: "g/p", ref: "main"}},
		},
		{
			name: "self-managed, default branch", host: "gitlab.example.com",
			want: want{client: &Client{log: zerolog.Nop(), URL: "https://gitlab.example.com", host: "gitlab.example.com", path: "g/p"}},
		},
		{
			name: "self-managed with a port", host: "gitlab.example.com:8443",
			want: want{client: &Client{log: zerolog.Nop(), URL: "https://gitlab.example.com:8443", host: "gitlab.example.com:8443", path: "g/p"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.client, NewClient(zerolog.Nop(), tt.host, "g/p", tt.ref))
		})
	}
}

func TestClientString(t *testing.T) {
	t.Parallel()
	type want struct {
		text string
	}
	tests := []struct {
		name   string
		client *Client
		want   want
	}{
		{name: "host and path", client: NewClient(zerolog.Nop(), "gitlab.com", "g/s/p", "main"), want: want{text: "gitlab.com/g/s/p"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.text, tt.client.String())
		})
	}
}

func TestClientGitlabClient(t *testing.T) {
	t.Parallel()
	type want struct {
		baseURL string
		error   assert.ErrorAssertionFunc
	}
	tests := []struct {
		name string
		host string
		want want
	}{
		{name: "gitlab.com", host: "gitlab.com", want: want{baseURL: "https://gitlab.com/api/v4/", error: assert.NoError}},
		{name: "self-managed", host: "gitlab.example.com", want: want{baseURL: "https://gitlab.example.com/api/v4/", error: assert.NoError}},
		{name: "self-managed with a port", host: "gitlab.example.com:8443", want: want{baseURL: "https://gitlab.example.com:8443/api/v4/", error: assert.NoError}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := NewClient(zerolog.Nop(), tt.host, "g/p", "")
			c.Token = "t"
			gl, err := c.gitlabClient()
			tt.want.error(t, err)
			assert.Equal(t, tt.want.baseURL, gl.BaseURL().String())
		})
	}
}

func TestClientResolve(t *testing.T) {
	t.Parallel()
	forbidden := route{status: http.StatusForbidden, body: `{"message": "403 Forbidden"}`}
	project := projectRoutes("", nil)[projectPath]
	type want struct {
		sha      string
		requests []string
		error    assert.ErrorAssertionFunc
	}
	tests := []struct {
		name   string
		routes map[string]route
		ref    string
		want   want
	}{
		{
			name:   "annotated tag, peeled to its commit",
			routes: projectRoutes("v1%2E0", nil),
			ref:    "v1.0",
			want:   want{sha: "abc", requests: []string{projectPath, commitPath("v1%2E0")}, error: assert.NoError},
		},
		{
			name:   "empty ref is the default branch",
			routes: projectRoutes("", nil),
			want:   want{sha: "abc", requests: []string{projectPath, commitPath("main")}, error: assert.NoError},
		},
		{
			name: "no project",
			ref:  "b",
			want: want{requests: []string{projectPath}, error: errorContains("project g/p not found, or the token can't read it")},
		},
		{
			name:   "no ref",
			routes: map[string]route{projectPath: project},
			ref:    "v1.0",
			want:   want{requests: []string{projectPath, commitPath("v1%2E0")}, error: errorContains("project g/p has no ref v1.0")},
		},
		{
			name:   "default branch gone",
			routes: map[string]route{projectPath: project},
			want:   want{requests: []string{projectPath, commitPath("main")}, error: errorContains("project g/p has no commit on its default branch")},
		},
		{
			name:   "no default branch",
			routes: map[string]route{projectPath: {body: `{"id": 1, "default_branch": ""}`}},
			want:   want{requests: []string{projectPath}, error: errorContains("project g/p has no commit on its default branch")},
		},
		{
			name:   "project refused",
			routes: map[string]route{projectPath: forbidden},
			want:   want{requests: []string{projectPath}, error: errorContains("read the CI configuration of g/p: ")},
		},
		{
			name:   "commit refused",
			routes: map[string]route{projectPath: project, commitPath("main"): forbidden},
			want:   want{requests: []string{projectPath, commitPath("main")}, error: errorContains("read the CI configuration of g/p: ")},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv, got := server(t, tt.routes)
			var logs bytes.Buffer
			client := testClient(srv, &logs, tt.ref)
			gl, err := client.gitlabClient()
			require.NoError(t, err)
			sha, err := client.resolve(t.Context(), gl)
			tt.want.error(t, err)
			assert.Equal(t, tt.want.sha, sha)
			assert.Equal(t, tt.want.requests, got.get(), "requests")
		})
	}
}

func TestClientFetch(t *testing.T) {
	t.Parallel()
	ci := "build: {}\n"
	forbidden := route{status: http.StatusForbidden, body: `{"message": "403 Forbidden"}`}
	type want struct {
		requests []string
		commit   string
		files    map[string]string
		error    assert.ErrorAssertionFunc
	}
	tests := []struct {
		name   string
		url    string
		routes map[string]route
		ref    string
		want   want
	}{
		{
			name:   "CI file of a ref",
			routes: projectRoutes("issue-102", &ci),
			ref:    "issue-102",
			want: want{
				requests: []string{projectPath, commitPath("issue-102"), ciPath},
				commit:   "abc",
				files:    map[string]string{CIConfigPath: ci},
				error:    assert.NoError,
			},
		},
		{
			name:   "default branch, no CI file",
			routes: projectRoutes("", nil),
			want: want{
				requests: []string{projectPath, commitPath("main"), ciPath},
				commit:   "abc",
				files:    map[string]string{},
				error:    assert.NoError,
			},
		},
		{
			name: "ref not resolved, CI file not read",
			ref:  "b",
			want: want{requests: []string{projectPath}, error: errorContains("project g/p not found, or the token can't read it")},
		},
		{
			name:   "CI file refused",
			routes: with(projectRoutes("", nil), ciPath, forbidden),
			want:   want{requests: []string{projectPath, commitPath("main"), ciPath}, error: errorContains("read the CI configuration of g/p: ")},
		},
		{
			name: "closed port",
			url:  "http://127.0.0.1:1",
			want: want{error: errorContains("read the CI configuration of g/p: ")},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv, got := server(t, tt.routes)
			var logs bytes.Buffer
			client := testClient(srv, &logs, tt.ref)
			ctx := t.Context()
			if tt.url != "" {
				client.URL = tt.url
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, 300*time.Millisecond)
				defer cancel()
			}
			s, err := client.Fetch(ctx)
			assert.Equal(t, tt.want.requests, got.get(), "requests")
			if !tt.want.error(t, err) || err != nil {
				return
			}
			files := map[string]string{}
			for p, data := range s.Files {
				files[p] = string(data)
			}
			assert.Equal(t, tt.want.commit, s.Commit)
			assert.JSONEq(t, `{"level":"debug","target":"gitlab.com/g/p","commit":"abc","message":"fetched"}`, logs.String())
			assert.Equal(t, tt.want.files, files)
		})
	}
}

func setToken(t *testing.T, env map[string]string) {
	t.Helper()
	for _, k := range []string{"GITHUB_TOKEN", "GH_TOKEN", "GITLAB_TOKEN"} {
		t.Setenv(k, env[k])
	}
}

//nolint:paralleltest // it sets the token variables, which the whole package shares
func TestClientToken(t *testing.T) {
	type want struct {
		error assert.ErrorAssertionFunc
		token string
	}
	tests := []struct {
		name string
		env  map[string]string
		own  string
		want want
	}{
		{name: "GITLAB_TOKEN", env: map[string]string{"GITLAB_TOKEN": "glt"}, want: want{error: assert.NoError, token: "glt"}},
		{
			name: "GITHUB_TOKEN is not read",
			env:  map[string]string{"GITHUB_TOKEN": "ght"},
			want: want{error: errorContains("GitLab needs a token: export GITLAB_TOKEN")},
		},
		{name: "the client's own token wins", env: map[string]string{"GITLAB_TOKEN": "env"}, own: "own", want: want{error: assert.NoError, token: "own"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setToken(t, tt.env)
			got, err := (&Client{Token: tt.own}).token()
			tt.want.error(t, err)
			assert.Equal(t, tt.want.token, got)
		})
	}
}
