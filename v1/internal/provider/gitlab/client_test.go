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
)

// write writes body as the response. A handler runs on another goroutine, so
// it reports an error without stopping the test.
func write(t *testing.T, w http.ResponseWriter, body string) {
	t.Helper()
	_, err := w.Write([]byte(body))
	assert.NoError(t, err)
}

// route is the answer of the test server to one request.
type route struct {
	status int // 200 when zero
	body   string
}

// requests are the requests a test server received, as path?query.
type requests struct {
	mu   sync.Mutex
	list []string
}

func (r *requests) get() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.list
}

// server answers each request with the route of its escaped path and query,
// or 404, and records the requests.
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

// The paths client-go asks for project g/p.
const (
	projectPath = "/api/v4/projects/g%2Fp"
	ciPath      = projectPath + "/repository/files/%2Egitlab-ci%2Eyml/raw?ref=abc"
)

func branchPath(b string) string { return projectPath + "/repository/branches/" + b }

// projectRoutes answers for project g/p, whose default branch is main and
// whose branch is at commit abc, with ci as its CI file, or none when ci is
// nil.
func projectRoutes(branch string, ci *string) map[string]route {
	routes := map[string]route{
		projectPath:                        {body: `{"id": 1, "default_branch": "main"}`},
		branchPath(cmp.Or(branch, "main")): {body: `{"name": "` + cmp.Or(branch, "main") + `", "commit": {"id": "abc"}}`},
	}
	if ci != nil {
		routes[ciPath] = route{body: *ci}
	}
	return routes
}

func TestNewClient(t *testing.T) {
	t.Parallel()
	type want struct {
		client *Client
	}
	tests := []struct {
		name   string
		host   string
		branch string
		want   want
	}{
		{
			name: "gitlab.com, branch", host: "gitlab.com", branch: "main",
			want: want{client: &Client{log: zerolog.Nop(), URL: "https://gitlab.com", host: "gitlab.com", path: "g/p", branch: "main"}},
		},
		{
			name: "self-managed, default branch", host: "gitlab.example.com",
			want: want{client: &Client{log: zerolog.Nop(), URL: "https://gitlab.example.com", host: "gitlab.example.com", path: "g/p"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.client, NewClient(zerolog.Nop(), tt.host, "g/p", tt.branch))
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
		url    string // instead of the test server's
		routes map[string]route
		branch string
		want   want
	}{
		{
			name:   "CI file of a branch",
			routes: projectRoutes("issue-102", &ci),
			branch: "issue-102",
			want: want{
				requests: []string{projectPath, branchPath("issue-102"), ciPath},
				commit:   "abc",
				files:    map[string]string{CIConfigPath: ci},
				error:    assert.NoError,
			},
		},
		{
			name:   "default branch, no CI file",
			routes: projectRoutes("", nil),
			want: want{
				requests: []string{projectPath, branchPath("main"), ciPath},
				commit:   "abc",
				files:    map[string]string{},
				error:    assert.NoError,
			},
		},
		{
			name:   "no project",
			branch: "b",
			want:   want{requests: []string{projectPath}, error: errorContains("project g/p not found, or the token can't read it")},
		},
		{
			name:   "no branch",
			routes: map[string]route{projectPath: projectRoutes("", nil)[projectPath]},
			branch: "nope",
			want:   want{requests: []string{projectPath, branchPath("nope")}, error: errorContains("project g/p has no branch nope")},
		},
		{
			name:   "default branch gone",
			routes: map[string]route{projectPath: projectRoutes("", nil)[projectPath]},
			want:   want{requests: []string{projectPath, branchPath("main")}, error: errorContains("project g/p has no commit on its default branch")},
		},
		{
			name:   "no default branch",
			routes: map[string]route{projectPath: {body: `{"id": 1, "default_branch": ""}`}},
			want:   want{requests: []string{projectPath}, error: errorContains("project g/p has no commit on its default branch")},
		},
		{
			name: "branch without a commit",
			routes: map[string]route{
				projectPath:     projectRoutes("", nil)[projectPath],
				branchPath("b"): {body: `{"name": "b"}`},
			},
			branch: "b",
			want:   want{requests: []string{projectPath, branchPath("b")}, error: errorContains("read the CI configuration of g/p: branch b has no commit")},
		},
		{
			name:   "project refused",
			routes: map[string]route{projectPath: forbidden},
			want:   want{requests: []string{projectPath}, error: errorContains("read the CI configuration of g/p: ")},
		},
		{
			name:   "branch refused",
			routes: map[string]route{projectPath: projectRoutes("", nil)[projectPath], branchPath("main"): forbidden},
			want:   want{requests: []string{projectPath, branchPath("main")}, error: errorContains("read the CI configuration of g/p: ")},
		},
		{
			name: "CI file refused",
			routes: func() map[string]route {
				r := projectRoutes("", nil)
				r[ciPath] = forbidden
				return r
			}(),
			want: want{requests: []string{projectPath, branchPath("main"), ciPath}, error: errorContains("read the CI configuration of g/p: ")},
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
			client := &Client{
				log: zerolog.New(&logs), URL: srv.URL, Token: "t", HTTP: srv.Client(),
				host: "gitlab.com", path: "g/p", branch: tt.branch,
			}
			ctx := t.Context()
			if tt.url != "" {
				client.URL = tt.url
				// client-go retries an unreachable instance: a short deadline
				// stops it after the first attempts.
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

// setToken sets the token variables to env for one test, and empties the
// others. It calls t.Setenv, so the test can't run in parallel.
func setToken(t *testing.T, env map[string]string) {
	t.Helper()
	for _, k := range []string{"GITHUB_TOKEN", "GH_TOKEN", "GITLAB_TOKEN"} {
		t.Setenv(k, env[k])
	}
}

// TestAPIToken sets the token variables, so it doesn't run in parallel.
//
//nolint:paralleltest // it sets the token variables, which the whole package shares
func TestClientToken(t *testing.T) {
	type want struct {
		error assert.ErrorAssertionFunc
		token string
	}
	tests := []struct {
		name string
		env  map[string]string
		own  string // the client's Token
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
