package github

import (
	"cmp"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	ghapi "github.com/cli/go-gh/v2/pkg/api"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func errorContains(s string) assert.ErrorAssertionFunc {
	return func(t assert.TestingT, err error, msgAndArgs ...any) bool {
		return assert.ErrorContains(t, err, s, msgAndArgs...)
	}
}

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
	urls []string
	auth []string
}

func (r *requests) add(req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	u := req.URL.Scheme + "://" + req.URL.Host + req.URL.EscapedPath()
	if req.URL.RawQuery != "" {
		u += "?" + req.URL.RawQuery
	}
	r.urls = append(r.urls, u)
	r.auth = append(r.auth, req.Header.Get("Authorization"))
}

func (r *requests) get() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.urls
}

func (r *requests) auths() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.auth
}

type redirect struct {
	addr string
	rt   http.RoundTripper
	got  *requests
}

func (r redirect) RoundTrip(req *http.Request) (*http.Response, error) {
	r.got.add(req)
	req = req.Clone(req.Context())
	req.URL.Scheme = "http"
	req.URL.Host = r.addr
	return r.rt.RoundTrip(req)
}

func testClient(srv *httptest.Server, got *requests, host, ref string) *Client {
	return &Client{
		Token:     "t",
		Transport: redirect{addr: srv.Listener.Addr().String(), rt: srv.Client().Transport, got: got},
		host:      cmp.Or(host, "github.com"),
		owner:     "o", repo: "r", ref: ref,
	}
}

func server(t *testing.T, routes map[string]route) (*httptest.Server, *requests) {
	t.Helper()
	got := &requests{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimPrefix(r.URL.EscapedPath(), "/api/v3")
		key := p
		if r.URL.RawQuery != "" {
			key += "?" + r.URL.RawQuery
		}
		rt, ok := routes[key]
		if !ok {
			rt = route{status: http.StatusNotFound, body: `{"message": "Not Found"}`}
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(cmp.Or(rt.status, http.StatusOK))
		write(t, w, rt.body)
	}))
	t.Cleanup(srv.Close)
	return srv, got
}

const (
	api         = "https://api.github.com"
	repoPath    = "/repos/o/r"
	commitsPath = repoPath + "/commits/"
)

func resolveRoutes(ref, sha string) map[string]route {
	return map[string]route{
		repoPath:                          {body: `{}`},
		commitsPath + cmp.Or(ref, "HEAD"): {body: `{"sha": "` + sha + `"}`},
	}
}

func with(routes map[string]route, key string, r route) map[string]route {
	routes[key] = r
	return routes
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
		{name: "ref", host: "github.com", path: "o/r", ref: "main", want: want{client: &Client{log: zerolog.Nop(), host: "github.com", owner: "o", repo: "r", ref: "main"}}},
		{name: "default branch on a GHES host", host: "ghes.corp.io", path: "o/r", want: want{client: &Client{log: zerolog.Nop(), host: "ghes.corp.io", owner: "o", repo: "r"}}},
		{name: "owner alone", host: "github.com", path: "o", want: want{error: `a GitHub target is owner/repo (got "o" on github.com)`}},
		{name: "path too long", host: "github.com", path: "o/r/x", want: want{error: `a GitHub target is owner/repo (got "o/r/x" on github.com)`}},
		{name: "host in the path", host: "github.com", path: "ghes.corp.io/o/r", want: want{error: `a GitHub target on another host is a URL: write "https://ghes.corp.io/o/r"`}},
		{name: "browser URL of a branch", host: "github.com", path: "o/r/tree/main", want: want{error: `a GitHub target is owner/repo (got "o/r/tree/main" on github.com)`}},
		{name: "empty repo", host: "github.com", path: "o/", want: want{error: `a GitHub target is owner/repo (got "o/" on github.com)`}},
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
			assert.Equal(t, "github", got.Name())
		})
	}
}

func TestClientResolve(t *testing.T) {
	t.Parallel()
	type want struct {
		sha   string
		urls  []string
		error assert.ErrorAssertionFunc
	}
	tests := []struct {
		name      string
		host      string
		ref       string
		routes    map[string]route
		want      want
		anonymous bool
	}{
		{
			name:   "annotated tag, peeled to its commit",
			ref:    "v1.0",
			routes: resolveRoutes("v1.0", "abc"),
			want:   want{sha: "abc", urls: []string{api + commitsPath + "v1.0"}, error: assert.NoError},
		},
		{
			name:   "empty ref is the default branch",
			routes: resolveRoutes("", "def"),
			want:   want{sha: "def", urls: []string{api + commitsPath + "HEAD"}, error: assert.NoError},
		},
		{
			name:   "branch with a slash",
			ref:    "feature/x y",
			routes: resolveRoutes("feature/x%20y", "abc"),
			want:   want{sha: "abc", urls: []string{api + commitsPath + "feature/x%20y"}, error: assert.NoError},
		},
		{
			name:   "GHES host",
			host:   "ghes.corp.io",
			routes: resolveRoutes("", "abc"),
			want: want{
				sha:   "abc",
				urls:  []string{"https://ghes.corp.io/api/v3" + commitsPath + "HEAD"},
				error: assert.NoError,
			},
		},
		{
			name:   "GHES host with a port",
			host:   "ghes.corp.io:8443",
			routes: resolveRoutes("", "abc"),
			want: want{
				sha:   "abc",
				urls:  []string{"https://ghes.corp.io:8443/api/v3" + commitsPath + "HEAD"},
				error: assert.NoError,
			},
		},
		{
			name:   "GHE.com host",
			host:   "octocorp.ghe.com",
			routes: resolveRoutes("", "abc"),
			want: want{
				sha:   "abc",
				urls:  []string{"https://api.octocorp.ghe.com" + commitsPath + "HEAD"},
				error: assert.NoError,
			},
		},
		{
			name: "no repository",
			ref:  "v1.0",
			want: want{urls: []string{api + commitsPath + "v1.0", api + repoPath}, error: errorContains("repository o/r not found, or the token can't read it")},
		},
		{
			name:      "repository not found without a token",
			anonymous: true,
			want:      want{urls: []string{api + commitsPath + "HEAD", api + repoPath}, error: errorContains("repository o/r not found, or it may be private: export GITHUB_TOKEN or GH_TOKEN to read it")},
		},
		{
			name:   "no ref",
			ref:    "v1.0",
			routes: map[string]route{repoPath: {body: `{}`}},
			want:   want{urls: []string{api + commitsPath + "v1.0", api + repoPath}, error: errorContains("o/r has no ref v1.0: check that it's pushed")},
		},
		{
			name:   "invalid ref",
			ref:    "v1.0",
			routes: with(resolveRoutes("", "abc"), commitsPath+"v1.0", route{status: http.StatusUnprocessableEntity, body: `{"message": "No commit found for SHA: v1.0"}`}),
			want:   want{urls: []string{api + commitsPath + "v1.0"}, error: errorContains("o/r has no ref v1.0: check that it's pushed")},
		},
		{
			name:   "empty repository",
			routes: with(resolveRoutes("", "abc"), commitsPath+"HEAD", route{status: http.StatusConflict, body: `{"message": "Git Repository is empty."}`}),
			want:   want{urls: []string{api + commitsPath + "HEAD"}, error: errorContains("o/r has no commit on its default branch")},
		},
		{
			name:   "no default branch",
			routes: map[string]route{repoPath: {body: `{}`}},
			want:   want{urls: []string{api + commitsPath + "HEAD", api + repoPath}, error: errorContains("o/r has no commit on its default branch")},
		},
		{
			name:   "repository refused",
			routes: map[string]route{repoPath: {status: http.StatusUnauthorized, body: `{"message": "Bad credentials"}`}},
			want:   want{urls: []string{api + commitsPath + "HEAD", api + repoPath}, error: errorContains("read o/r: HTTP 401: Bad credentials")},
		},
		{
			name:   "commit refused",
			routes: with(resolveRoutes("", "abc"), commitsPath+"HEAD", route{status: http.StatusForbidden, body: `{"message": "Forbidden"}`}),
			want:   want{urls: []string{api + commitsPath + "HEAD"}, error: errorContains("read o/r: HTTP 403: Forbidden")},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv, got := server(t, tt.routes)
			client := testClient(srv, got, tt.host, tt.ref)
			rest, err := ghapi.NewRESTClient(client.options("t"))
			require.NoError(t, err)
			sha, err := client.resolve(t.Context(), &Session{REST: rest, Anonymous: tt.anonymous})
			tt.want.error(t, err)
			assert.Equal(t, tt.want.sha, sha)
			assert.Equal(t, tt.want.urls, got.get(), "requests")
			assert.Equal(t, int64(len(tt.want.urls)), client.requests.Sent(), "counted requests")
			for _, a := range got.auths() {
				assert.Equal(t, "token t", a)
			}
		})
	}
}

func TestClientSession(t *testing.T) {
	t.Parallel()
	type want struct {
		sha     string
		graphql string
		error   assert.ErrorAssertionFunc
	}
	tests := []struct {
		name   string
		host   string
		routes map[string]route
		want   want
	}{
		{
			name:   "github.com",
			routes: with(resolveRoutes("", "abc"), "/graphql", route{body: `{"data": {"viewer": {"login": "me"}}}`}),
			want:   want{sha: "abc", graphql: api + "/graphql", error: assert.NoError},
		},
		{
			name:   "GHES host with a port",
			host:   "ghes.corp.io:8443",
			routes: with(resolveRoutes("", "abc"), "/api/graphql", route{body: `{"data": {"viewer": {"login": "me"}}}`}),
			want:   want{sha: "abc", graphql: "https://ghes.corp.io:8443/api/graphql", error: assert.NoError},
		},
		{
			name:   "GHE.com host",
			host:   "octocorp.ghe.com",
			routes: with(resolveRoutes("", "abc"), "/graphql", route{body: `{"data": {"viewer": {"login": "me"}}}`}),
			want:   want{sha: "abc", graphql: "https://api.octocorp.ghe.com/graphql", error: assert.NoError},
		},
		{name: "ref not resolved", want: want{error: errorContains("repository o/r not found, or the token can't read it")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv, got := server(t, tt.routes)
			c := testClient(srv, got, tt.host, "")
			s, err := c.Session(t.Context())
			tt.want.error(t, err)
			if err != nil {
				assert.Nil(t, s)
				return
			}
			assert.Equal(t, tt.want.sha, s.SHA)
			assert.Equal(t, []string{c.host, "o", "r"}, []string{s.Host, s.Owner, s.Repo})
			again, err := c.Session(t.Context())
			require.NoError(t, err)
			assert.Same(t, s, again)

			var data struct {
				Viewer struct {
					Login string `json:"login"`
				} `json:"viewer"`
			}
			require.NoError(t, s.GraphQL.DoWithContext(t.Context(), "{ viewer { login } }", nil, &data))
			assert.Equal(t, "me", data.Viewer.Login)
			urls := got.get()
			assert.Len(t, urls, 2, "one request for the session, sent once, and the query")
			assert.Equal(t, tt.want.graphql, urls[len(urls)-1])
			assert.Equal(t, int64(2), c.requests.Sent(), "counted requests")
			for _, a := range got.auths() {
				assert.Equal(t, "token t", a)
			}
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
		{name: "owner/repo on github.com", client: &Client{host: "github.com", owner: "o", repo: "r", ref: "main"}, want: want{text: "github.com/o/r"}},
		{name: "owner/repo on a GHES host", client: &Client{host: "ghes.corp.io:8443", owner: "o", repo: "r"}, want: want{text: "ghes.corp.io:8443/o/r"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.text, tt.client.String())
		})
	}
}

func TestAuthTransportRoundTrip(t *testing.T) {
	t.Parallel()
	type want struct {
		auth string
	}
	tests := []struct {
		name   string
		host   string
		token  string
		header string
		want   want
	}{
		{name: "the host, port included", token: "t", want: want{auth: "token t"}},
		{name: "another host", token: "t", host: "other.example.com:1"},
		{name: "a token already set", token: "t", header: "token gh", want: want{auth: "token gh"}},
		{name: "no token: the header of the client goes", header: "token none"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var got string
			srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				got = r.Header.Get("Authorization")
			}))
			t.Cleanup(srv.Close)
			a := authTransport{host: cmp.Or(tt.host, srv.Listener.Addr().String()), token: tt.token, rt: srv.Client().Transport}
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, http.NoBody)
			require.NoError(t, err)
			if tt.header != "" {
				req.Header.Set("Authorization", tt.header)
			}
			resp, err := a.RoundTrip(req)
			require.NoError(t, err)
			require.NoError(t, resp.Body.Close())
			assert.Equal(t, tt.want.auth, got)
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
		{name: "GITHUB_TOKEN", env: map[string]string{"GITHUB_TOKEN": "ght"}, want: "ght"},
		{name: "GH_TOKEN", env: map[string]string{"GH_TOKEN": "gh"}, want: "gh"},
		{name: "GITHUB_TOKEN wins over GH_TOKEN", env: map[string]string{"GITHUB_TOKEN": "ght", "GH_TOKEN": "gh"}, want: "ght"},
		{name: "GITLAB_TOKEN is not read", env: map[string]string{"GITLAB_TOKEN": "glt"}},
		{name: "the client's own token wins", env: map[string]string{"GITHUB_TOKEN": "env"}, own: "own", want: "own"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setToken(t, tt.env)
			assert.Equal(t, tt.want, (&Client{Token: tt.own}).readToken())
		})
	}
}
