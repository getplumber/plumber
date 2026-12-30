package github

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"io/fs"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/fstest"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/check"
	providergithub "github.com/getplumber/plumber/v1/internal/provider/github"
	"github.com/getplumber/plumber/v1/internal/report"
	"github.com/getplumber/plumber/v1/internal/yamldoc"
)

type toServer struct {
	addr string
	rt   http.RoundTripper
}

func (s toServer) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	req.URL.Scheme, req.URL.Host = "http", s.addr
	return s.rt.RoundTrip(req)
}

type remoteFiles map[string]map[string]string

func (r remoteFiles) answer(vars map[string]string) (data map[string]any, failures []map[string]any) {
	data = map[string]any{}
	for i := 0; vars[fmt.Sprintf("owner%d", i)] != ""; i++ {
		alias := fmt.Sprintf("r%d", i)
		value := func(name string) string { return vars[fmt.Sprintf("%s%d", name, i)] }
		ref := strings.TrimSuffix(value("commit"), "^{commit}")
		repo := value("owner") + "/" + value("name")
		if !slices.ContainsFunc(slices.Collect(maps.Keys(r)), func(k string) bool { return strings.HasPrefix(k, repo+"@") }) {
			data[alias] = nil
			failures = append(failures, map[string]any{"type": "NOT_FOUND", "path": []string{alias}, "message": "Could not resolve"})
			continue
		}
		files, ok := r[repo+"@"+ref]
		if !ok {
			data[alias] = map[string]any{"commit": nil, "files": nil}
			continue
		}
		oid := files["oid"]
		if oid == "" {
			oid = "def"
		}
		found := map[string]any{}
		for _, name := range []string{"file", "file_yml", "file_yaml", "dockerfile"} {
			text, ok := files[value(name)]
			switch {
			case value(name) == "":
			case ok:
				found[name] = map[string]any{"mode": 0o100644, "object": map[string]any{"text": text, "isBinary": text == "binary"}}
			default:
				found[name] = nil
				failures = append(failures, map[string]any{"type": "NOT_FOUND", "path": []string{alias, "files", name}, "message": "Could not resolve file"})
			}
		}
		for n := range model.EntryPoints {
			if _, ok := files[vars[fmt.Sprintf("entry%d_%d", n, i)]]; ok {
				found[entryPointAlias(n)] = map[string]any{"mode": 0o100644}
			}
		}
		data[alias] = map[string]any{"commit": map[string]string{"oid": oid}, "files": found}
	}
	return data, failures
}

func gitHub(t *testing.T, host string, answer func(vars map[string]string) (data map[string]any, failures []map[string]any), status func(vars map[string]string) int) (client *providergithub.Client, queries *atomic.Int64) {
	t.Helper()
	queries = &atomic.Int64{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if !strings.HasSuffix(r.URL.Path, "/graphql") {
			assert.NoError(t, json.NewEncoder(w).Encode(map[string]string{"sha": "abc"}))
			return
		}
		queries.Add(1)
		var body struct {
			Query     string            `json:"query"`
			Variables map[string]string `json:"variables"`
		}
		assert.NoError(t, json.NewDecoder(r.Body).Decode(&body))
		if host != "github.com" {
			assert.NotRegexp(t, "securityVulnerabilities|immutable", body.Query)
		}
		if code := status(body.Variables); code != 0 {
			w.WriteHeader(code)
			return
		}
		data, failures := answer(body.Variables)
		assert.NoError(t, json.NewEncoder(w).Encode(map[string]any{"data": data, "errors": failures}))
	}))
	t.Cleanup(srv.Close)
	c, err := providergithub.New(zerolog.Nop(), host, "o/r", "")
	require.NoError(t, err)
	c.Token, c.Transport = "t", toServer{addr: srv.Listener.Addr().String(), rt: srv.Client().Transport}
	return c, queries
}

func composite(uses ...string) string {
	return "runs:\n  using: composite\n  steps:\n    - uses: " + strings.Join(uses, "\n    - uses: ") + "\n"
}

func ciWorkflow(uses ...string) string {
	return "jobs:\n  build:\n    steps:\n      - uses: " + strings.Join(uses, "\n      - uses: ") + "\n"
}

func call(uses string) string {
	return "jobs:\n  build:\n    uses: " + uses + "\n"
}

func many(n int, format string) []string {
	var out []string
	for i := range n {
		out = append(out, fmt.Sprintf(format, i))
	}
	return out
}

func TestImporterRun(t *testing.T) {
	t.Parallel()
	const (
		ci   = ".github/workflows/ci.yml"
		blob = "https://github.com/"
		node = "runs:\n  using: node24\n"
	)
	long := "x: &x [" + strings.Repeat("a, ", 200000) + "]\ny: *x\n"
	wide := remoteFiles{"acme/wide@v1": {"action.yml": composite(many(102, "acme/leaf/a%d@v1")...)}, "acme/leaf@v1": {}}
	for _, dir := range many(102, "a%d") {
		wide["acme/leaf@v1"][dir+"/action.yml"] = node
	}
	type want struct {
		files    map[string][]string
		degraded []report.Degradation
		invalid  []string
		logs     string
		unread   int
		own      map[string]string
		queries  int64
	}
	tests := []struct {
		name    string
		own     fs.FS
		remote  remoteFiles
		status  map[int]int
		offline bool
		host    string
		needs   []check.Need
		want    want
	}{
		{
			name: "no import, no query",
			own:  fstest.MapFS{ci: {Data: []byte("jobs:\n  build:\n    steps:\n      - run: echo\n      - uses: docker://alpine:3\n")}},
			want: want{files: map[string][]string{}},
		},
		{
			name: "imports whose aliases copy too much",
			own: fstest.MapFS{
				ci:               {Data: []byte("jobs:\n  build:\n    steps:\n      - uses: acme/big@v1\n      - uses: ./own\n  call:\n    uses: acme/ci/.github/workflows/w.yml@v1\n")},
				"own/action.yml": {Data: []byte(long)},
			},
			remote: remoteFiles{"acme/big@v1": {"action.yml": long}, "acme/ci@v1": {".github/workflows/w.yml": long}},
			want: want{
				files: map[string][]string{},
				degraded: []report.Degradation{
					{Subject: "own/action.yml", Reason: "line 2: " + yamldoc.ErrTooManyCopies.Error()},
					{Subject: "the action acme/big@v1", Reason: "parse https://github.com/acme/big/blob/v1/action.yml: line 2: " + yamldoc.ErrTooManyCopies.Error()},
					{Subject: "the reusable workflow acme/ci/.github/workflows/w.yml@v1", Reason: "parse https://github.com/acme/ci/blob/v1/.github/workflows/w.yml: line 2: " + yamldoc.ErrTooManyCopies.Error()},
				},
				unread:  3,
				queries: 1,
			},
		},
		{
			name: "one query per level, the chain starts at the workflow",
			own:  fstest.MapFS{ci: {Data: []byte(ciWorkflow("acme/outer/sub@v1", "acme/setup@v2"))}},
			remote: remoteFiles{
				"acme/outer@v1": {"sub/action.yml": composite("acme/inner@v3")},
				"acme/setup@v2": {"action.yaml": node},
				"acme/inner@v3": {"action.yml": node},
			},
			want: want{
				files: map[string][]string{
					blob + "acme/outer/blob/v1/sub/action.yml": {ci, "acme/outer/sub@v1"},
					blob + "acme/setup/blob/v2/action.yaml":    {ci, "acme/setup@v2"},
					blob + "acme/inner/blob/v3/action.yml":     {ci, "acme/outer/sub@v1", "acme/inner@v3"},
				},
				queries: 2,
			},
		},
		{
			name: "each import is read once, and a cycle stops",
			own:  fstest.MapFS{ci: {Data: []byte(ciWorkflow("acme/a@v1", "Acme/A@v1"))}},
			remote: remoteFiles{
				"acme/a@v1": {"action.yml": composite("acme/b@v1")},
				"acme/b@v1": {"action.yml": composite("acme/a@v1")},
			},
			want: want{
				files: map[string][]string{
					blob + "acme/a/blob/v1/action.yml": {ci, "acme/a@v1"},
					blob + "acme/b/blob/v1/action.yml": {ci, "acme/a@v1", "acme/b@v1"},
				},
				queries: 2,
			},
		},
		{
			name: "own actions are read from the repository, and what they import from GitHub",
			own: fstest.MapFS{
				ci:                     {Data: []byte(ciWorkflow("./ci/outer", "./missing"))},
				"ci/outer/action.yml":  {Data: []byte(composite("./ci/inner", "acme/setup@v1"))},
				"ci/inner/action.yaml": {Data: []byte(node)},
			},
			remote: remoteFiles{"acme/setup@v1": {"action.yml": node}},
			want: want{
				files: map[string][]string{
					"ci/outer/action.yml":                  {ci, "./ci/outer"},
					"ci/inner/action.yaml":                 {ci, "./ci/outer", "./ci/inner"},
					blob + "acme/setup/blob/v1/action.yml": {ci, "./ci/outer", "acme/setup@v1"},
				},
				logs:    "github: the action ./missing isn't in the repository, so it isn't read",
				queries: 1,
			},
		},
		{
			name: "reusable workflows of other repositories, and the ones they call in their own",
			own:  fstest.MapFS{ci: {Data: []byte(call("acme/ci/.github/workflows/a.yml@v1"))}},
			remote: remoteFiles{"acme/ci@v1": {
				".github/workflows/a.yml": call("./.github/workflows/b.yml"),
				".github/workflows/b.yml": ciWorkflow("acme/ci/setup@v1"),
				"setup/action.yml":        node,
			}},
			want: want{
				files: map[string][]string{
					blob + "acme/ci/blob/v1/.github/workflows/a.yml": {ci, "acme/ci/.github/workflows/a.yml@v1"},
					blob + "acme/ci/blob/v1/.github/workflows/b.yml": {ci, "acme/ci/.github/workflows/a.yml@v1", "acme/ci/.github/workflows/b.yml@v1"},
					blob + "acme/ci/blob/v1/setup/action.yml": {
						ci, "acme/ci/.github/workflows/a.yml@v1", "acme/ci/.github/workflows/b.yml@v1", "acme/ci/setup@v1",
					},
				},
				queries: 3,
			},
		},
		{
			name: "the project's own reusable workflows are already read",
			own: fstest.MapFS{
				ci:                        {Data: []byte("jobs:\n  a:\n    uses: ./.github/workflows/b.yml\n  b:\n    uses: O/r/.github/workflows/b.yml@v1\n")},
				".github/workflows/b.yml": {Data: []byte("jobs: {}\n")},
			},
			remote: remoteFiles{"O/r@v1": {"oid": "abc", ".github/workflows/b.yml": "jobs: {}\n"}},
			want:   want{files: map[string][]string{}, own: map[string]string{"o/r/.github/workflows/b.yml@v1": ".github/workflows/b.yml"}, queries: 1},
		},
		{
			name:   "the project's own reusable workflow at another commit is another file",
			own:    fstest.MapFS{ci: {Data: []byte(call("o/r/.github/workflows/b.yml@v1"))}},
			remote: remoteFiles{"o/r@v1": {".github/workflows/b.yml": "jobs: {}\n"}},
			want: want{
				files:   map[string][]string{blob + "o/r/blob/v1/.github/workflows/b.yml": {ci, "o/r/.github/workflows/b.yml@v1"}},
				queries: 1,
			},
		},
		{
			name: "own actions behind symbolic links",
			own: fstest.MapFS{
				ci:                       {Data: []byte(ciWorkflow("./link", "./broken"))},
				"link":                   {Data: []byte("tools/build"), Mode: fs.ModeSymlink},
				"tools/build/action.yml": {Data: []byte(node)},
				"broken/action.yml":      {Data: []byte("../shared.yml"), Mode: fs.ModeSymlink},
			},
			want: want{
				files:    map[string][]string{"link/action.yml": {ci, "./link"}},
				degraded: []report.Degradation{{Subject: "the action ./broken", Reason: "broken/action.yml is a symbolic link to a file that isn't read"}},
				unread:   1,
			},
		},
		{
			name: "imports that can't be read",
			own: fstest.MapFS{ci: {Data: []byte(
				"jobs:\n  a:\n    uses: acme/files/.github/workflows/none.yml@v1\n  b:\n    steps:\n" +
					"      - uses: acme/private@v1\n      - uses: acme/files@v9\n      - uses: acme/files@v1\n      - uses: acme/files/bin@v1\n" +
					"      - uses: acme/files/bad@v1\n      - uses: acme/files/docker@v1\n",
			)}},
			remote: remoteFiles{"acme/files@v1": {"bin/action.yml": "binary", "bad/action.yml": "runs: [\n", "docker/Dockerfile": "FROM alpine"}},
			want: want{
				files: map[string][]string{},
				degraded: []report.Degradation{
					{Subject: "the action acme/files/bad@v1", Reason: "parse " + blob + "acme/files/blob/v1/bad/action.yml: yaml: line 1: did not find expected node content"},
					{Subject: "the action acme/files/bin@v1", Reason: "bin/action.yml is binary or too large"},
					{Subject: "the action acme/files@v1", Reason: "no file action.yml"},
					{Subject: "the action acme/files@v9", Reason: "no ref v9"},
					{Subject: "the action acme/private@v1", Reason: "not found, or the token can't read it"},
					{Subject: "the reusable workflow acme/files/.github/workflows/none.yml@v1", Reason: "no file .github/workflows/none.yml"},
				},
				unread:  6,
				queries: 1,
			},
		},
		{
			name:   "a call that fails",
			own:    fstest.MapFS{ci: {Data: []byte(ciWorkflow("acme/a@v1", "acme/b@v1"))}},
			status: map[int]int{0: http.StatusBadGateway, len("acme"): http.StatusBadGateway},
			want: want{
				files: map[string][]string{},
				degraded: []report.Degradation{
					{Subject: "the action acme/a@v1", Reason: "call failed (502)"},
					{Subject: "the action acme/b@v1", Reason: "call failed (502)"},
				},
				unread:  2,
				queries: 3,
			},
		},
		{
			name:   "a query GitHub doesn't finish is sent again in halves",
			own:    fstest.MapFS{ci: {Data: []byte(ciWorkflow("acme/a@v1", "acme/b@v1"))}},
			remote: remoteFiles{"acme/a@v1": {"action.yml": node}, "acme/b@v1": {"action.yml": node}},
			status: map[int]int{len("acme"): http.StatusGatewayTimeout},
			want: want{
				files: map[string][]string{
					blob + "acme/a/blob/v1/action.yml": {ci, "acme/a@v1"},
					blob + "acme/b/blob/v1/action.yml": {ci, "acme/b@v1"},
				},
				queries: 3,
			},
		},
		{
			name: "own actions of the wrong shape",
			own: fstest.MapFS{
				ci:               {Data: []byte(ciWorkflow("./bad", "./dir"))},
				"bad/action.yml": {Data: []byte("runs: [\n")},
				"dir/action.yml": {Mode: fs.ModeDir},
			},
			want: want{
				files:    map[string][]string{},
				degraded: []report.Degradation{{Subject: "the action ./dir", Reason: "invalid argument"}},
				unread:   1,
				invalid:  []string{"parse bad/action.yml: yaml: line 1: did not find expected node content"},
			},
		},
		{
			name:   "past the limit of nested imports",
			own:    fstest.MapFS{ci: {Data: []byte(ciWorkflow("acme/wide@v1"))}},
			remote: wide,
			want: want{
				files: func() map[string][]string {
					files := map[string][]string{blob + "acme/wide/blob/v1/action.yml": {ci, "acme/wide@v1"}}
					for _, dir := range many(100, "a%d") {
						files[blob+"acme/leaf/blob/v1/"+dir+"/action.yml"] = []string{ci, "acme/wide@v1", "acme/leaf/" + dir + "@v1"}
					}
					return files
				}(),
				degraded: []report.Degradation{{Subject: "2 more nested imports", Reason: "a run reads 100 at most"}},
				unread:   2,
				queries:  3,
			},
		},
		{
			name:   "GitHub Enterprise Server isn't asked for fields it may not have",
			own:    fstest.MapFS{ci: {Data: []byte(ciWorkflow("acme/a@v1"))}},
			remote: remoteFiles{"acme/a@v1": {"action.yml": node}},
			host:   "ghe.acme.com",
			needs:  []check.Need{need.Revisions, need.Advisories},
			want: want{
				files:   map[string][]string{"https://ghe.acme.com/acme/a/blob/v1/action.yml": {ci, "acme/a@v1"}},
				logs:    "github: GitHub Enterprise Server, the advisories of the actions aren't read",
				queries: 1,
			},
		},
		{
			name: "offline, an own action whose aliases copy too much counts with the other imports",
			own: fstest.MapFS{
				ci:               {Data: []byte("jobs:\n  build:\n    steps:\n      - uses: acme/a@v1\n      - uses: ./own\n")},
				"own/action.yml": {Data: []byte(long)},
			},
			offline: true,
			want: want{
				files:    map[string][]string{},
				degraded: []report.Degradation{{Subject: "own/action.yml", Reason: "line 2: " + yamldoc.ErrTooManyCopies.Error()}},
				unread:   2,
				logs:     "github: offline, 1 import from another repository isn't read",
			},
		},
		{
			name: "offline, own actions are read and the other imports counted",
			own: fstest.MapFS{
				ci:              {Data: []byte(ciWorkflow("./ci", "acme/a@v1"))},
				"ci/action.yml": {Data: []byte(composite("acme/b@v1"))},
			},
			offline: true,
			want: want{
				files:  map[string][]string{"ci/action.yml": {ci, "./ci"}},
				unread: 2,
				logs:   "github: offline, 2 imports from other repositories aren't read",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var logs bytes.Buffer
			in := analyzer.Input{Log: zerolog.New(&logs), Files: tt.own, Degraded: &analyzer.Degraded{}}
			client, queries := gitHub(t, cmp.Or(tt.host, "github.com"), tt.remote.answer, func(vars map[string]string) int { return tt.status[len(vars["owner1"])] })
			if !tt.offline {
				in.Provider = client
			}
			doc, err := Load(in.Files)
			require.NoError(t, err)
			require.NoError(t, newImporter(in, doc, reading(tt.needs...)).run(t.Context()))
			assert.Equal(t, tt.want.files, doc.Chains())
			assert.Equal(t, tt.want.degraded, in.Degraded.List())
			assert.Equal(t, tt.want.unread, doc.Imports.Unread)
			var own map[string]string
			for key, w := range doc.Imports.Own {
				own = map[string]string{key: w.Plumber.Path}
			}
			assert.Equal(t, tt.want.own, own)
			var invalid []string
			for _, file := range doc.Imports.Invalid {
				invalid = append(invalid, file.String())
			}
			assert.Equal(t, tt.want.invalid, invalid)
			assert.Contains(t, logs.String(), tt.want.logs)
			assert.Equal(t, tt.want.queries, queries.Load())
		})
	}
}

func TestImporterRunFails(t *testing.T) {
	t.Parallel()
	refused, err := providergithub.New(zerolog.Nop(), "github.com", "o/r", "")
	require.NoError(t, err)
	refused.Token = "t"
	refused.Transport = toServer{addr: "127.0.0.1:0", rt: http.DefaultTransport}
	type want struct {
		error string
	}
	tests := []struct {
		name string
		in   analyzer.Input
		want want
	}{
		{name: "a provider with no session", in: analyzer.Input{Provider: forge("github")}, want: want{error: "github gives no GitHub session"}},
		{name: "a session that doesn't open", in: analyzer.Input{Provider: refused}, want: want{error: "read o/r"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			w, err := model.Parse("ci.yml", []byte(ciWorkflow("acme/a@v1")))
			require.NoError(t, err)
			doc, err := Load(fstest.MapFS{})
			require.NoError(t, err)
			doc.Workflows = append(doc.Workflows, w)
			assert.ErrorContains(t, newImporter(tt.in, doc, nil).run(t.Context()), tt.want.error)
		})
	}
}

func TestUnreadImports(t *testing.T) {
	t.Parallel()
	type want struct {
		text string
	}
	tests := []struct {
		name string
		n    int
		want want
	}{
		{name: "one", n: 1, want: want{text: "1 import from another repository isn't read"}},
		{name: "several", n: 2, want: want{text: "2 imports from other repositories aren't read"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.text, unreadImports(tt.n))
		})
	}
}
