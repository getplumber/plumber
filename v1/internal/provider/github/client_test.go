package github

import (
	"bytes"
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

// errorContains checks that the error contains s.
func errorContains(s string) assert.ErrorAssertionFunc {
	return func(t assert.TestingT, err error, msgAndArgs ...any) bool {
		return assert.ErrorContains(t, err, s, msgAndArgs...)
	}
}

// write writes body as the response, failing the test on an error. It runs
// in the handler's goroutine, so it reports with assert, never require.
func write(t *testing.T, w http.ResponseWriter, body string) {
	t.Helper()
	_, err := w.Write([]byte(body))
	assert.NoError(t, err)
}

// requests are what a test server received.
type requests struct {
	mu   sync.Mutex
	refs string   // "commit tree" variables of the last workflows query
	raw  []string // escaped path and query of each REST request
}

// redirect sends every request to the test server at addr: go-gh builds the
// URLs of api.github.com from the API's host.
type redirect struct {
	addr string
	rt   http.RoundTripper
}

func (r redirect) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	req.URL.Scheme = "http"
	req.URL.Host = r.addr
	return r.rt.RoundTrip(req)
}

// testClient returns the client of owner/repo at branch on the test server srv.
func testClient(srv *httptest.Server, owner, repo, branch string) *Client {
	return &Client{
		Token:     "t",
		Transport: redirect{addr: srv.Listener.Addr().String(), rt: srv.Client().Transport},
		owner:     owner, repo: repo, branch: branch,
	}
}

// server answers the workflows query with data, and serves the raw files
// of the REST fallback by escaped path and query. data that starts with
// {"errors" is the whole answer, a GraphQL error.
func server(t *testing.T, data string, raw map[string]string) (*httptest.Server, *requests) {
	t.Helper()
	got := &requests{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.mu.Lock()
		defer got.mu.Unlock()
		// go-gh sends the API's token, never one of gh's config.
		assert.Equal(t, "token t", r.Header.Get("Authorization"))
		if r.URL.Path == "/graphql" {
			var body struct {
				Variables map[string]string `json:"variables"`
			}
			assert.NoError(t, json.NewDecoder(r.Body).Decode(&body))
			got.refs = body.Variables["commit"] + " " + body.Variables["tree"]
			if strings.HasPrefix(data, `{"errors"`) {
				write(t, w, data)
				return
			}
			write(t, w, `{"data": `+data+`}`)
			return
		}
		key := r.URL.EscapedPath() + "?" + r.URL.RawQuery
		got.raw = append(got.raw, key)
		content, ok := raw[key]
		if !ok {
			http.NotFound(w, r)
			return
		}
		assert.Equal(t, "application/vnd.github.raw+json", r.Header.Get("Accept"))
		write(t, w, content)
	}))
	t.Cleanup(srv.Close)
	return srv, got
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
		name   string
		branch string
		want   want
	}{
		{name: "branch", branch: "main", want: want{client: &Client{log: zerolog.Nop(), owner: "o", repo: "r", branch: "main"}}},
		{name: "default branch", want: want{client: &Client{log: zerolog.Nop(), owner: "o", repo: "r"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.client, NewClient(zerolog.Nop(), "o", "r", tt.branch))
		})
	}
}

func TestClientFetch(t *testing.T) {
	t.Parallel()
	const noWorkflows = `{"repository": {"commit": {"oid": "abc"}, "workflows": null}}`
	type want struct {
		refs   string // "commit tree" variables of the query
		commit string
		files  map[string]string
		error  assert.ErrorAssertionFunc
	}
	tests := []struct {
		name   string
		addr   string            // instead of the test server's
		data   string            // answer to the workflows query
		raw    map[string]string // files of the REST fallback
		branch string
		want   want
	}{
		{
			name:   "YAML blobs, a truncated one read again, nothing else",
			data:   fetchData,
			raw:    map[string]string{"/repos/o/r/contents/.github/workflows/big.yml?ref=abc": "jobs: {big: {}}\n"},
			branch: "issue-102",
			want: want{
				refs:   "refs/heads/issue-102 refs/heads/issue-102:.github/workflows",
				commit: "abc",
				files: map[string]string{
					".github/workflows/ci.yml":  "jobs: {}\n",
					".github/workflows/big.yml": "jobs: {big: {}}\n",
				},
				error: assert.NoError,
			},
		},
		{
			name: "default branch, no .github/workflows",
			data: noWorkflows,
			want: want{refs: "HEAD HEAD:.github/workflows", commit: "abc", files: map[string]string{}, error: assert.NoError},
		},
		{
			name:   "no repository",
			data:   `{"repository": null}`,
			branch: "nope",
			want:   want{refs: "refs/heads/nope refs/heads/nope:.github/workflows", error: errorContains("repository o/r not found")},
		},
		{
			name:   "no branch",
			data:   `{"repository": {"commit": null}}`,
			branch: "nope",
			want:   want{refs: "refs/heads/nope refs/heads/nope:.github/workflows", error: errorContains("o/r has no branch nope")},
		},
		{
			name:   "an annotated tag, not a commit",
			data:   `{"repository": {"commit": {}}}`,
			branch: "nope",
			want:   want{refs: "refs/heads/nope refs/heads/nope:.github/workflows", error: errorContains("o/r has no branch nope")},
		},
		{
			name: "default branch without a commit",
			data: `{"repository": {"commit": null}}`,
			want: want{refs: "HEAD HEAD:.github/workflows", error: errorContains("o/r has no commit on its default branch")},
		},
		{
			name:   "truncated blob not served",
			data:   fetchData,
			branch: "nope",
			want: want{
				refs:  "refs/heads/nope refs/heads/nope:.github/workflows",
				error: errorContains("read .github/workflows/big.yml: HTTP 404"),
			},
		},
		{
			name: "GraphQL error",
			data: `{"errors": [{"message": "Bad credentials"}]}`,
			want: want{refs: "HEAD HEAD:.github/workflows", error: errorContains("GraphQL: Bad credentials")},
		},
		{
			name: "closed port",
			addr: "127.0.0.1:1",
			want: want{refs: " ", error: errorContains(`"https://api.github.com/graphql"`)},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv, got := server(t, tt.data, tt.raw)
			var logs bytes.Buffer
			client := testClient(srv, "o", "r", tt.branch)
			client.log = zerolog.New(&logs)
			if tt.addr != "" {
				client.Transport = redirect{addr: tt.addr, rt: srv.Client().Transport}
				got.refs = " " // the query never reaches the server
			}
			s, err := client.Fetch(t.Context())
			assert.Equal(t, tt.want.refs, got.refs, "variables of the query")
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
			assert.JSONEq(t, `{"level":"debug","target":"github.com/o/r","commit":"abc","message":"fetched"}`, logs.String())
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
		{name: "owner/repo on github.com", client: NewClient(zerolog.Nop(), "o", "r", "main"), want: want{text: "github.com/o/r"}},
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
		url   string // escaped path and query the server must receive
		data  string // the file the server holds at url; empty for none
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
			raw := map[string]string{}
			if tt.want.data != "" {
				raw[tt.want.url] = tt.want.data
			}
			srv, got := server(t, "{}", raw)
			client := testClient(srv, tt.owner, tt.repo, "")
			_, rest, err := client.apiClients()
			require.NoError(t, err)
			data, err := client.raw(t.Context(), rest, tt.path, tt.commit)
			assert.Equal(t, []string{tt.want.url}, got.raw, "requests")
			tt.want.error(t, err)
			if err != nil {
				return
			}
			assert.Equal(t, tt.want.data, string(data))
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
