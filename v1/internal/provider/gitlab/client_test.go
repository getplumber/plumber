package gitlab

import (
	"bytes"
	"cmp"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	gitlab "gitlab.com/gitlab-org/api/client-go"
)

func errorContains(part string) assert.ErrorAssertionFunc {
	return func(t assert.TestingT, err error, msgAndArgs ...any) bool {
		return assert.ErrorContains(t, err, part, msgAndArgs...)
	}
}

func write(t *testing.T, w http.ResponseWriter, body string) {
	t.Helper()
	_, err := w.Write([]byte(body))
	assert.NoError(t, err)
}

type route struct {
	status    int
	body      string
	header    map[string]string
	anonymous bool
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
		rt, ok := routes[key]
		if rt.anonymous {
			assert.Empty(t, r.Header.Get("Private-Token"))
		} else {
			assert.Equal(t, "t", r.Header.Get("Private-Token"))
		}
		if !ok {
			rt = route{status: http.StatusNotFound, body: `{"message": "404 Not Found"}`}
		}
		for k, v := range rt.header {
			w.Header().Set(k, v)
		}
		w.WriteHeader(cmp.Or(rt.status, http.StatusOK))
		write(t, w, rt.body)
	}))
	t.Cleanup(srv.Close)
	return srv, got
}

const (
	graphqlPath = "/api/graphql"
	projectPath = "/api/v4/projects/g%2Fp"
)

func commitPath(ref string) string { return projectPath + "/repository/commits/" + ref }

func projectRoutes(ref, sha string) map[string]route {
	return map[string]route{
		projectPath:                     {body: `{"id": 1, "default_branch": "main"}`},
		commitPath(cmp.Or(ref, "main")): {body: `{"id": "` + sha + `"}`},
	}
}

func testClient(srv *httptest.Server, logs *bytes.Buffer, ref string) *Client {
	return &Client{
		log: zerolog.New(logs), URL: srv.URL, Token: "t", HTTP: srv.Client(),
		host: "gitlab.com", path: "g/p", ref: ref,
	}
}

func TestNew(t *testing.T) {
	t.Parallel()
	type want struct {
		client *Client
		error  string
	}
	tests := []struct {
		name string
		host string
		path string
		ref  string
		want want
	}{
		{
			name: "gitlab.com, ref", host: "gitlab.com", path: "g/p", ref: "main",
			want: want{client: &Client{log: zerolog.Nop(), URL: "https://gitlab.com", host: "gitlab.com", path: "g/p", ref: "main"}},
		},
		{
			name: "self-managed, default branch", host: "gitlab.example.com", path: "g/s/p",
			want: want{client: &Client{log: zerolog.Nop(), URL: "https://gitlab.example.com", host: "gitlab.example.com", path: "g/s/p"}},
		},
		{
			name: "self-managed with a port", host: "gitlab.example.com:8443", path: "g/p",
			want: want{client: &Client{log: zerolog.Nop(), URL: "https://gitlab.example.com:8443", host: "gitlab.example.com:8443", path: "g/p"}},
		},
		{name: "group alone", host: "gitlab.com", path: "g", want: want{error: `a GitLab target is group/project, with any subgroups (got "g" on gitlab.com)`}},
		{name: "browser URL", host: "gitlab.com", path: "g/p/-/tree/main", want: want{error: `a GitLab target is group/project, with any subgroups (got "g/p/-/tree/main" on gitlab.com)`}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := New(zerolog.Nop(), tt.host, tt.path, tt.ref)
			if tt.want.error != "" {
				require.EqualError(t, err, tt.want.error)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want.client, got)
			assert.Equal(t, "gitlab", got.Name())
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
		{name: "host and path", client: &Client{host: "gitlab.com", path: "g/s/p", ref: "main"}, want: want{text: "gitlab.com/g/s/p"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.text, tt.client.String())
		})
	}
}

func TestClientSession(t *testing.T) {
	t.Parallel()
	forbidden := route{status: http.StatusForbidden, body: `{"message": "403 Forbidden"}`}
	project := projectRoutes("", "abc")[projectPath]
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
			routes: projectRoutes("v1%2E0", "abc"),
			ref:    "v1.0",
			want:   want{sha: "abc", requests: []string{projectPath, commitPath("v1%2E0")}, error: assert.NoError},
		},
		{
			name:   "empty ref is the default branch",
			routes: projectRoutes("", "abc"),
			want:   want{sha: "abc", requests: []string{projectPath, commitPath("main")}, error: assert.NoError},
		},
		{
			name: "no project",
			ref:  "b",
			want: want{requests: []string{projectPath, commitPath("b")}, error: errorContains("project g/p not found, or the token can't read it")},
		},
		{
			name:   "no ref",
			routes: map[string]route{projectPath: project},
			ref:    "v1.0",
			want:   want{requests: []string{projectPath, commitPath("v1%2E0")}, error: errorContains("project g/p has no ref v1.0: check that it's pushed")},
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
			want:   want{requests: []string{projectPath}, error: errorContains("read g/p: ")},
		},
		{
			name:   "commit refused",
			routes: map[string]route{projectPath: project, commitPath("main"): forbidden},
			want:   want{requests: []string{projectPath, commitPath("main")}, error: errorContains("read g/p: ")},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv, got := server(t, tt.routes)
			var logs bytes.Buffer
			client := testClient(srv, &logs, tt.ref)
			s, err := client.Session(t.Context())
			tt.want.error(t, err)
			if err == nil {
				assert.Equal(t, tt.want.sha, s.SHA)
				assert.Equal(t, 1, int(s.Project.ID))
				assert.Equal(t, []string{"gitlab.com", "g/p", srv.URL}, []string{s.Host, s.Path, s.URL})
				assert.NotNil(t, s.API)
				assert.NotNil(t, s.HTTP)
				again, err := client.Session(t.Context())
				require.NoError(t, err)
				assert.Same(t, s, again)
			}
			if tt.ref == "" {
				assert.Equal(t, tt.want.requests, got.get(), "requests, the commit after the project")
			} else {
				assert.ElementsMatch(t, tt.want.requests, got.get(), "requests, the project and the commit at once")
			}
			assert.Equal(t, int64(len(tt.want.requests)), client.requests.Sent(), "counted requests")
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
func TestClientReadToken(t *testing.T) {
	tests := []struct {
		name string
		env  map[string]string
		own  string
		want string
	}{
		{name: "GITLAB_TOKEN", env: map[string]string{"GITLAB_TOKEN": "glt"}, want: "glt"},
		{name: "GITHUB_TOKEN is not read", env: map[string]string{"GITHUB_TOKEN": "ght"}},
		{name: "the client's own token wins", env: map[string]string{"GITLAB_TOKEN": "env"}, own: "own", want: "own"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setToken(t, tt.env)
			assert.Equal(t, tt.want, (&Client{Token: tt.own}).readToken())
		})
	}
}

func testSession(t *testing.T, srv *httptest.Server, auth gitlab.AuthSource) *Session {
	t.Helper()
	api, err := gitlab.NewAuthSourceClient(auth, gitlab.WithBaseURL(srv.URL), gitlab.WithHTTPClient(srv.Client()))
	require.NoError(t, err)
	return &Session{API: api, Path: "g/p"}
}

func TestSessionReadPublicProject(t *testing.T) {
	t.Parallel()
	const mayBePrivate = "project g/p not found, or it may be private: export GITLAB_TOKEN to read it"
	project := route{anonymous: true, body: `{"id": 1, "default_branch": "main", "path_with_namespace": "new/p"}`}
	refusal := func(status int) route { return route{anonymous: true, status: status, body: `{"message": "no"}`} }
	answer := func(body string) route { return route{anonymous: true, body: body} }
	type want struct {
		ciFile string
		error  assert.ErrorAssertionFunc
	}
	tests := []struct {
		name   string
		routes map[string]route
		want   want
	}{
		{
			name:   "the CI file of the settings",
			routes: map[string]route{projectPath: project, graphqlPath: answer(`{"data": {"project": {"ciConfigPathOrDefault": "ci/main.yml"}}}`)},
			want:   want{ciFile: "ci/main.yml", error: assert.NoError},
		},
		{name: "project not found", routes: map[string]route{projectPath: refusal(http.StatusNotFound)}, want: want{error: errorContains(mayBePrivate)}},
		{name: "instance closed to anonymous readers", routes: map[string]route{projectPath: refusal(http.StatusUnauthorized)}, want: want{error: errorContains(mayBePrivate)}},
		{name: "public project with a private repository", routes: map[string]route{projectPath: answer(`{"id": 1}`)}, want: want{error: errorContains(mayBePrivate)}},
		{name: "failed read", routes: map[string]route{projectPath: refusal(http.StatusBadRequest)}, want: want{error: errorContains("read g/p: ")}},
		{
			name:   "CI file path refused",
			routes: map[string]route{projectPath: project, graphqlPath: refusal(http.StatusForbidden)},
			want:   want{error: errorContains("read g/p: the path of the CI file: ")},
		},
		{
			name:   "no answer for the CI file path",
			routes: map[string]route{projectPath: project, graphqlPath: answer(`{"data": {"project": null}}`)},
			want:   want{error: errorContains("read g/p: the path of the CI file: GitLab gave no answer")},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv, _ := server(t, tt.routes)
			p, err := testSession(t, srv, gitlab.Unauthenticated{}).readPublicProject(t.Context())
			tt.want.error(t, err)
			if err == nil {
				assert.Equal(t, tt.want.ciFile, p.CIConfigPath)
			}
		})
	}
}
