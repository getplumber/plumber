package github

import (
	"bytes"
	"cmp"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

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
	refs string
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

func testClient(srv *httptest.Server, got *requests, host, owner, repo, ref string) *Client {
	return &Client{
		Token:     "t",
		Transport: redirect{addr: srv.Listener.Addr().String(), rt: srv.Client().Transport, got: got},
		host:      cmp.Or(host, "github.com"),
		owner:     owner, repo: repo, ref: ref,
	}
}

func apiPath(p string) string {
	p = strings.TrimPrefix(p, "/api/v3")
	if p == "/api/graphql" {
		return "/graphql"
	}
	return p
}

func server(t *testing.T, data string, routes map[string]route) (*httptest.Server, *requests) {
	t.Helper()
	got := &requests{refs: " "}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := apiPath(r.URL.EscapedPath())
		if p == "/graphql" {
			var body struct {
				Variables map[string]string `json:"variables"`
			}
			assert.NoError(t, json.NewDecoder(r.Body).Decode(&body))
			got.mu.Lock()
			got.refs = body.Variables["commit"] + " " + body.Variables["tree"]
			got.mu.Unlock()
			if strings.HasPrefix(data, `{"errors"`) {
				write(t, w, data)
				return
			}
			write(t, w, `{"data": `+data+`}`)
			return
		}
		key := p
		if r.URL.RawQuery != "" {
			key += "?" + r.URL.RawQuery
		}
		rt, ok := routes[key]
		if !ok {
			rt = route{status: http.StatusNotFound, body: `{"message": "Not Found"}`}
		}
		if strings.Contains(key, "/contents/") {
			assert.Equal(t, "application/vnd.github.raw+json", r.Header.Get("Accept"))
		} else {
			assert.NotContains(t, r.Header.Get("Accept"), "raw")
			w.Header().Set("Content-Type", "application/json")
		}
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
		repoPath:                          {body: `{"default_branch": "main"}`},
		commitsPath + cmp.Or(ref, "main"): {body: `{"sha": "` + sha + `"}`},
	}
}

func with(routes map[string]route, key string, r route) map[string]route {
	routes[key] = r
	return routes
}

const fetchData = `{"repository": {
  "commit": {"oid": "abc"},
  "workflows": {"entries": [
    {"name": "ci.yml", "type": "blob", "object": {"text": "jobs: {}\n", "isTruncated": false, "isBinary": false}},
    {"name": "big.yml", "type": "blob", "object": {"text": "jo", "isTruncated": true, "isBinary": false}},
    {"name": "logo.png", "type": "blob", "object": {"text": null, "isTruncated": false, "isBinary": true}},
    {"name": "big.json", "type": "blob", "object": {"text": "{", "isTruncated": true, "isBinary": false}},
    {"name": "notes.md", "type": "blob", "object": {"text": "x", "isTruncated": false, "isBinary": false}},
    {"name": "sub", "type": "tree", "object": {}}
  ]}
}}`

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
		{name: "ref", host: "github.com", ref: "main", want: want{client: &Client{log: zerolog.Nop(), host: "github.com", owner: "o", repo: "r", ref: "main"}}},
		{name: "default branch on a GHES host", host: "ghes.corp.io", want: want{client: &Client{log: zerolog.Nop(), host: "ghes.corp.io", owner: "o", repo: "r"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.client, NewClient(zerolog.Nop(), tt.host, "o", "r", tt.ref))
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
		name   string
		host   string
		ref    string
		routes map[string]route
		want   want
	}{
		{
			name:   "annotated tag, peeled to its commit",
			ref:    "v1.0",
			routes: resolveRoutes("v1.0", "abc"),
			want:   want{sha: "abc", urls: []string{api + repoPath, api + commitsPath + "v1.0"}, error: assert.NoError},
		},
		{
			name:   "empty ref is the default branch",
			routes: resolveRoutes("", "def"),
			want:   want{sha: "def", urls: []string{api + repoPath, api + commitsPath + "main"}, error: assert.NoError},
		},
		{
			name:   "branch with a slash",
			ref:    "feature/x y",
			routes: resolveRoutes("feature/x%20y", "abc"),
			want:   want{sha: "abc", urls: []string{api + repoPath, api + commitsPath + "feature/x%20y"}, error: assert.NoError},
		},
		{
			name:   "GHES host",
			host:   "ghes.corp.io",
			routes: resolveRoutes("", "abc"),
			want: want{
				sha:   "abc",
				urls:  []string{"https://ghes.corp.io/api/v3" + repoPath, "https://ghes.corp.io/api/v3" + commitsPath + "main"},
				error: assert.NoError,
			},
		},
		{
			name:   "GHES host with a port",
			host:   "ghes.corp.io:8443",
			routes: resolveRoutes("", "abc"),
			want: want{
				sha:   "abc",
				urls:  []string{"https://ghes.corp.io:8443/api/v3" + repoPath, "https://ghes.corp.io:8443/api/v3" + commitsPath + "main"},
				error: assert.NoError,
			},
		},
		{
			name:   "GHE.com host",
			host:   "octocorp.ghe.com",
			routes: resolveRoutes("", "abc"),
			want: want{
				sha:   "abc",
				urls:  []string{"https://api.octocorp.ghe.com" + repoPath, "https://api.octocorp.ghe.com" + commitsPath + "main"},
				error: assert.NoError,
			},
		},
		{
			name: "no repository",
			ref:  "v1.0",
			want: want{urls: []string{api + repoPath}, error: errorContains("repository o/r not found, or the token can't read it")},
		},
		{
			name:   "no ref",
			ref:    "v1.0",
			routes: map[string]route{repoPath: {body: `{"default_branch": "main"}`}},
			want:   want{urls: []string{api + repoPath, api + commitsPath + "v1.0"}, error: errorContains("o/r has no ref v1.0")},
		},
		{
			name:   "invalid ref",
			ref:    "v1.0",
			routes: with(resolveRoutes("", "abc"), commitsPath+"v1.0", route{status: http.StatusUnprocessableEntity, body: `{"message": "No commit found for SHA: v1.0"}`}),
			want:   want{urls: []string{api + repoPath, api + commitsPath + "v1.0"}, error: errorContains("o/r has no ref v1.0")},
		},
		{
			name:   "empty repository",
			routes: with(resolveRoutes("", "abc"), commitsPath+"main", route{status: http.StatusConflict, body: `{"message": "Git Repository is empty."}`}),
			want:   want{urls: []string{api + repoPath, api + commitsPath + "main"}, error: errorContains("o/r has no commit on its default branch")},
		},
		{
			name:   "no default branch",
			routes: map[string]route{repoPath: {body: `{"default_branch": ""}`}},
			want:   want{urls: []string{api + repoPath}, error: errorContains("o/r has no commit on its default branch")},
		},
		{
			name:   "repository refused",
			routes: map[string]route{repoPath: {status: http.StatusUnauthorized, body: `{"message": "Bad credentials"}`}},
			want:   want{urls: []string{api + repoPath}, error: errorContains("read the workflows of o/r: HTTP 401: Bad credentials")},
		},
		{
			name:   "commit refused",
			routes: with(resolveRoutes("", "abc"), commitsPath+"main", route{status: http.StatusForbidden, body: `{"message": "Forbidden"}`}),
			want:   want{urls: []string{api + repoPath, api + commitsPath + "main"}, error: errorContains("read the workflows of o/r: HTTP 403: Forbidden")},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv, got := server(t, "{}", tt.routes)
			client := testClient(srv, got, tt.host, "o", "r", tt.ref)
			rest, _, _, err := client.apiClients()
			require.NoError(t, err)
			sha, err := client.resolve(t.Context(), rest)
			tt.want.error(t, err)
			assert.Equal(t, tt.want.sha, sha)
			assert.Equal(t, tt.want.urls, got.get(), "requests")
			for _, a := range got.auths() {
				assert.Equal(t, "token t", a)
			}
		})
	}
}

func TestClientFetch(t *testing.T) {
	t.Parallel()
	const noWorkflows = `{"repository": {"commit": {"oid": "abc"}, "workflows": null}}`
	type want struct {
		refs   string
		urls   []string
		commit string
		files  map[string]string
		error  assert.ErrorAssertionFunc
	}
	tests := []struct {
		name   string
		host   string
		addr   string
		data   string
		routes map[string]route
		ref    string
		want   want
	}{
		{
			name:   "YAML blobs, a truncated one read again, nothing else",
			data:   fetchData,
			routes: with(resolveRoutes("issue-102", "abc"), repoPath+"/contents/.github/workflows/big.yml?ref=abc", route{body: "jobs: {big: {}}\n"}),
			ref:    "issue-102",
			want: want{
				refs: "abc abc:.github/workflows",
				urls: []string{
					api + repoPath, api + commitsPath + "issue-102", api + "/graphql",
					api + repoPath + "/contents/.github/workflows/big.yml?ref=abc",
				},
				commit: "abc",
				files: map[string]string{
					".github/workflows/ci.yml":  "jobs: {}\n",
					".github/workflows/big.yml": "jobs: {big: {}}\n",
				},
				error: assert.NoError,
			},
		},
		{
			name:   "default branch, no .github/workflows",
			data:   noWorkflows,
			routes: resolveRoutes("", "abc"),
			want: want{
				refs:   "abc abc:.github/workflows",
				urls:   []string{api + repoPath, api + commitsPath + "main", api + "/graphql"},
				commit: "abc",
				files:  map[string]string{},
				error:  assert.NoError,
			},
		},
		{
			name:   "GHES host",
			host:   "ghes.corp.io",
			data:   noWorkflows,
			routes: resolveRoutes("", "abc"),
			want: want{
				refs:   "abc abc:.github/workflows",
				urls:   []string{"https://ghes.corp.io/api/v3" + repoPath, "https://ghes.corp.io/api/v3" + commitsPath + "main", "https://ghes.corp.io/api/graphql"},
				commit: "abc",
				files:  map[string]string{},
				error:  assert.NoError,
			},
		},
		{
			name: "ref not resolved, workflows not read",
			ref:  "nope",
			want: want{refs: " ", urls: []string{api + repoPath}, error: errorContains("repository o/r not found")},
		},
		{
			name:   "repository gone after the ref",
			data:   `{"repository": null}`,
			routes: resolveRoutes("", "abc"),
			want: want{
				refs:  "abc abc:.github/workflows",
				urls:  []string{api + repoPath, api + commitsPath + "main", api + "/graphql"},
				error: errorContains("repository o/r not found"),
			},
		},
		{
			name:   "commit gone after the ref",
			data:   `{"repository": {"commit": null}}`,
			routes: resolveRoutes("", "abc"),
			want: want{
				refs:  "abc abc:.github/workflows",
				urls:  []string{api + repoPath, api + commitsPath + "main", api + "/graphql"},
				error: errorContains("read the workflows of o/r: no commit abc"),
			},
		},
		{
			name:   "truncated blob not served",
			data:   fetchData,
			routes: resolveRoutes("", "abc"),
			want: want{
				refs: "abc abc:.github/workflows",
				urls: []string{
					api + repoPath, api + commitsPath + "main", api + "/graphql",
					api + repoPath + "/contents/.github/workflows/big.yml?ref=abc",
				},
				error: errorContains("read .github/workflows/big.yml: HTTP 404"),
			},
		},
		{
			name:   "GraphQL error",
			data:   `{"errors": [{"message": "Bad credentials"}]}`,
			routes: resolveRoutes("", "abc"),
			want: want{
				refs:  "abc abc:.github/workflows",
				urls:  []string{api + repoPath, api + commitsPath + "main", api + "/graphql"},
				error: errorContains("read the workflows of o/r: GraphQL: Bad credentials"),
			},
		},
		{
			name: "closed port",
			addr: "127.0.0.1:1",
			want: want{refs: " ", urls: []string{api + repoPath}, error: errorContains(`"https://api.github.com/repos/o/r"`)},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv, got := server(t, tt.data, tt.routes)
			var logs bytes.Buffer
			client := testClient(srv, got, tt.host, "o", "r", tt.ref)
			client.log = zerolog.New(&logs)
			if tt.addr != "" {
				client.Transport = redirect{addr: tt.addr, rt: srv.Client().Transport, got: got}
			}
			s, err := client.Fetch(t.Context())
			assert.Equal(t, tt.want.refs, got.refs, "variables of the query")
			assert.Equal(t, tt.want.urls, got.get(), "requests")
			tt.want.error(t, err)
			if err != nil {
				return
			}
			files := map[string]string{}
			for p, data := range s.Files {
				files[p] = string(data)
			}
			assert.Equal(t, tt.want.commit, s.Commit)
			assert.Equal(t, tt.want.files, files)
			assert.JSONEq(t, `{"level":"debug","target":"`+client.String()+`","commit":"abc","message":"fetched"}`, logs.String())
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
		{name: "owner/repo on github.com", client: NewClient(zerolog.Nop(), "github.com", "o", "r", "main"), want: want{text: "github.com/o/r"}},
		{name: "owner/repo on a GHES host", client: NewClient(zerolog.Nop(), "ghes.corp.io:8443", "o", "r", ""), want: want{text: "ghes.corp.io:8443/o/r"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.text, tt.client.String())
		})
	}
}

func TestClientRaw(t *testing.T) {
	t.Parallel()
	type want struct {
		url   string
		data  string
		error assert.ErrorAssertionFunc
	}
	tests := []struct {
		name   string
		owner  string
		repo   string
		path   string
		commit string
		want   want
	}{
		{
			name:   "file at a commit",
			owner:  "o",
			repo:   "r",
			path:   ".github/workflows/ci.yml",
			commit: "abc",
			want:   want{url: "/repos/o/r/contents/.github/workflows/ci.yml?ref=abc", data: "content", error: assert.NoError},
		},
		{
			name:   "every part escaped, slashes of the path kept",
			owner:  "o o",
			repo:   "r#r",
			path:   ".github/workflows/my ci?.yml",
			commit: "a&b",
			want: want{
				url:   "/repos/o%20o/r%23r/contents/.github/workflows/my%20ci%3F.yml?ref=a%26b",
				data:  "content",
				error: assert.NoError,
			},
		},
		{
			name:   "file the commit doesn't have",
			owner:  "o",
			repo:   "r",
			path:   "nope.yml",
			commit: "abc",
			want:   want{url: "/repos/o/r/contents/nope.yml?ref=abc", error: errorContains("HTTP 404")},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			routes := map[string]route{}
			if tt.want.data != "" {
				routes[tt.want.url] = route{body: tt.want.data}
			}
			srv, got := server(t, "{}", routes)
			client := testClient(srv, got, "", tt.owner, tt.repo, "")
			_, raw, _, err := client.apiClients()
			require.NoError(t, err)
			data, err := client.raw(t.Context(), raw, tt.path, tt.commit)
			assert.Equal(t, []string{api + tt.want.url}, got.get(), "requests")
			tt.want.error(t, err)
			if err != nil {
				return
			}
			assert.Equal(t, tt.want.data, string(data))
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
		header string
		want   want
	}{
		{name: "the host, port included", host: "", want: want{auth: "token t"}},
		{name: "another host", host: "other.example.com:1"},
		{name: "a token already set", host: "", header: "token gh", want: want{auth: "token gh"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var got string
			srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				got = r.Header.Get("Authorization")
			}))
			t.Cleanup(srv.Close)
			a := authTransport{host: cmp.Or(tt.host, srv.Listener.Addr().String()), token: "t", rt: srv.Client().Transport}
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

func TestTreeEntryIsWorkflow(t *testing.T) {
	t.Parallel()
	text := "x"
	blob := func(name string) treeEntry {
		e := treeEntry{Name: name, Type: "blob"}
		e.Object.Text = &text
		return e
	}
	binary := blob("a.yml")
	binary.Object.IsBinary = true
	noText := blob("a.yml")
	noText.Object.Text = nil
	type want struct {
		workflow bool
	}
	tests := []struct {
		name  string
		entry treeEntry
		want  want
	}{
		{name: ".yml", entry: blob("ci.yml"), want: want{workflow: true}},
		{name: ".yaml", entry: blob("ci.yaml"), want: want{workflow: true}},
		{name: "other extension", entry: blob("big.json")},
		{name: "directory", entry: treeEntry{Name: "sub.yml", Type: "tree"}},
		{name: "binary", entry: binary},
		{name: "no text", entry: noText},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.workflow, tt.entry.isWorkflow())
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
		{name: "GITHUB_TOKEN", env: map[string]string{"GITHUB_TOKEN": "ght"}, want: want{error: assert.NoError, token: "ght"}},
		{name: "GH_TOKEN", env: map[string]string{"GH_TOKEN": "gh"}, want: want{error: assert.NoError, token: "gh"}},
		{
			name: "GITHUB_TOKEN wins over GH_TOKEN",
			env:  map[string]string{"GITHUB_TOKEN": "ght", "GH_TOKEN": "gh"},
			want: want{error: assert.NoError, token: "ght"},
		},
		{
			name: "GITLAB_TOKEN is not read",
			env:  map[string]string{"GITLAB_TOKEN": "glt"},
			want: want{error: errorContains("GitHub needs a token: export GITHUB_TOKEN or GH_TOKEN")},
		},
		{name: "the client's own token wins", env: map[string]string{"GITHUB_TOKEN": "env"}, own: "own", want: want{error: assert.NoError, token: "own"}},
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
