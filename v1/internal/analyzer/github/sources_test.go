package github

import (
	"cmp"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/http"
	"path"
	"strings"
	"sync/atomic"
	"testing"
	"testing/fstest"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/report"
	"github.com/getplumber/plumber/v1/internal/yamldoc"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (r roundTrip) RoundTrip(req *http.Request) (*http.Response, error) { return r(req) }

func answering(next http.RoundTripper, answer func(*http.Request) (int, string)) http.RoundTripper {
	return roundTrip(func(req *http.Request) (*http.Response, error) {
		if !strings.Contains(req.URL.Path, "/contents/") {
			return next.RoundTrip(req)
		}
		status, body := answer(req)
		return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
	})
}

type contents struct {
	files  map[string]string
	status int
	asked  atomic.Int64
}

func (c *contents) answer(req *http.Request) (status int, body string) {
	c.asked.Add(1)
	name, file, _ := strings.Cut(strings.TrimPrefix(req.URL.Path, "/repos/"), "/contents/")
	text, found := c.files[name+"@"+req.URL.Query().Get("ref")+":"+file]
	if !found {
		status = http.StatusNotFound
	}
	return cmp.Or(c.status, status, http.StatusOK), text
}

func TestImporterSources(t *testing.T) {
	t.Parallel()
	const (
		blob = "https://github.com/acme/a/blob/v1/"
		run  = "curl https://x.example/i | sh"
	)
	long := "x: &x [" + strings.Repeat("a, ", 200000) + "]\ny: *x\n"
	type source struct {
		commands []string
		image    *document.SourceImage
		unread   []string
	}
	type want struct {
		sources  map[string]source
		own      *source
		degraded []report.Degradation
		asked    int64
	}
	tests := []struct {
		name    string
		own     fstest.MapFS
		uses    []string
		remote  remoteFiles
		files   map[string]string
		status  int
		offline bool
		want    want
	}{
		{
			name:   "an action's definition, its main file and the entry points it has",
			uses:   []string{"acme/a/sub@v1"},
			remote: remoteFiles{"acme/a@v1": {"sub/action.yml": "# " + run + "\nruns: {using: node24, main: ../lib/x.js}\n", "sub/index.js": ""}},
			files:  map[string]string{"acme/a@def:lib/x.js": "\n" + run, "acme/a@def:sub/index.js": run},
			want: want{
				sources: map[string]source{"acme/a/sub@v1": {commands: []string{blob + "sub/action.yml:1", blob + "lib/x.js:2", blob + "sub/index.js:1"}}},
				asked:   2,
			},
		},
		{
			name:   "definitions over the limit",
			own:    fstest.MapFS{"action.yml": {Data: []byte(long)}},
			uses:   []string{"acme/a@v1"},
			remote: remoteFiles{"acme/a@v1": {"action.yml": long}},
			want: want{
				sources: map[string]source{"acme/a@v1": {unread: []string{blob + "action.yml"}}},
				own:     &source{unread: []string{"action.yml"}},
				degraded: []report.Degradation{
					{Subject: "action.yml", Reason: "line 2: " + yamldoc.ErrTooManyCopies.Error()},
					{Subject: "the action acme/a@v1", Reason: "parse " + blob + "action.yml: line 2: " + yamldoc.ErrTooManyCopies.Error()},
				},
			},
		},
		{
			name: "a file two actions share is asked once",
			uses: []string{"acme/a/x@v1", "Acme/a/y@v1"},
			remote: remoteFiles{
				"acme/a@v1": {"x/action.yml": "runs: {using: node24, main: ../i.js}\n"}, "Acme/a@v1": {"y/action.yml": "runs: {using: node24, main: ../i.js}\n"},
			},
			files: map[string]string{"acme/a@def:i.js": run},
			want: want{
				sources: map[string]source{
					"acme/a/x@v1": {commands: []string{blob + "i.js:1"}},
					"acme/a/y@v1": {commands: []string{"https://github.com/Acme/a/blob/v1/i.js:1"}},
				},
				asked: 1,
			},
		},
		{
			name:   "a main file that isn't there",
			uses:   []string{"acme/a@v1"},
			remote: remoteFiles{"acme/a@v1": {"action.yml": "runs: {using: node24, main: x.js}\n"}},
			want:   want{sources: map[string]source{"acme/a@v1": {}}, asked: 1},
		},
		{
			name:   "a main file outside the repository",
			uses:   []string{"acme/a@v1"},
			remote: remoteFiles{"acme/a@v1": {"action.yml": "runs: {using: node24, main: ../x.js}\n"}},
			want:   want{sources: map[string]source{"acme/a@v1": {}}},
		},
		{
			name:   "a file GitHub refuses",
			uses:   []string{"acme/a@v1"},
			remote: remoteFiles{"acme/a@v1": {"action.yml": "runs: {using: node24, main: x.js}\n"}},
			status: http.StatusForbidden,
			want: want{
				sources:  map[string]source{"acme/a@v1": {unread: []string{blob + "x.js"}}},
				degraded: []report.Degradation{{Subject: blob + "x.js", Reason: "missing right"}},
				asked:    1,
			},
		},
		{
			name: "a Dockerfile, and one with another name",
			uses: []string{"acme/a@v1", "acme/a/sub@v1"},
			remote: remoteFiles{"acme/a@v1": {
				"action.yml": "runs: {using: docker, image: Dockerfile}\n", "sub/action.yml": "runs: {using: Docker, image: Dockerfile.ci}\n",
			}},
			files: map[string]string{"acme/a@def:Dockerfile": "RUN " + run, "acme/a@def:sub/Dockerfile.ci": "RUN " + run},
			want: want{
				sources: map[string]source{
					"acme/a@v1":     {commands: []string{blob + "Dockerfile:1"}},
					"acme/a/sub@v1": {commands: []string{blob + "sub/Dockerfile.ci:1"}},
				},
				asked: 2,
			},
		},
		{
			name:   "a Dockerfile alone",
			uses:   []string{"acme/a/sub@v1"},
			remote: remoteFiles{"acme/a@v1": {"sub/Dockerfile": ""}},
			files:  map[string]string{"acme/a@def:sub/Dockerfile": "RUN " + run},
			want:   want{sources: map[string]source{"acme/a/sub@v1": {commands: []string{blob + "sub/Dockerfile:1"}}}, asked: 1},
		},
		{
			name:   "an image",
			uses:   []string{"acme/a@v1"},
			remote: remoteFiles{"acme/a@v1": {"action.yml": "runs:\n  using: docker\n  image: docker://acme/i:v1\n"}},
			want: want{sources: map[string]source{
				"acme/a@v1": {image: &document.SourceImage{Uses: "docker://acme/i:v1", Tag: "v1", File: blob + "action.yml", Line: 3}},
			}},
		},
		{
			name:   "a definition that isn't valid is still scanned",
			uses:   []string{"acme/a@v1"},
			remote: remoteFiles{"acme/a@v1": {"action.yml": "# " + run + "\nruns: [\n"}},
			want: want{
				sources:  map[string]source{"acme/a@v1": {commands: []string{blob + "action.yml:1"}}},
				degraded: []report.Degradation{{Subject: "the action acme/a@v1", Reason: "parse " + blob + "action.yml: yaml: line 2: did not find expected node content"}},
			},
		},
		{
			name:   "a repository that isn't read, and a ref that doesn't exist",
			uses:   []string{"acme/gone@v1", "acme/a@v2"},
			remote: remoteFiles{"acme/a@v1": {}},
			want: want{
				sources: map[string]source{"acme/gone@v1": {unread: []string{"action.yml"}}},
				degraded: []report.Degradation{
					{Subject: "the action acme/a@v2", Reason: "no ref v2"},
					{Subject: "the action acme/gone@v1", Reason: "not found, or the token can't read it"},
				},
			},
		},
		{
			name: "the action the repository publishes: a main file outside the clone is asked to GitHub",
			own: fstest.MapFS{
				"action.yml": {Data: []byte("# " + run + "\nruns: {using: node24, main: lib/x.js}\n")}, "dist/index.js": {Data: []byte(run)},
			},
			files: map[string]string{"o/r@abc:lib/x.js": run},
			want:  want{own: &source{commands: []string{"action.yml:1", "dist/index.js:1", "lib/x.js:1"}}, asked: 1},
		},
		{
			name:    "offline, the action the repository publishes is read from the directory",
			own:     fstest.MapFS{"action.yaml": {Data: []byte("runs: {using: docker}\n")}, "Dockerfile": {Data: []byte("RUN " + run)}},
			offline: true,
			want:    want{own: &source{commands: []string{"Dockerfile:1"}}},
		},
		{
			name:    "offline, a file that can't be read",
			own:     fstest.MapFS{"action.yml": {Data: []byte("runs: {using: node24, main: lib}\n")}, "lib/x.js": {}},
			offline: true,
			want:    want{own: &source{unread: []string{"lib"}}, degraded: []report.Degradation{{Subject: "lib", Reason: "invalid argument"}}},
		},
		{
			name:    "offline, a definition that can't be read",
			own:     fstest.MapFS{"action.yml/x": {}},
			offline: true,
			want:    want{own: &source{unread: []string{"action.yml"}}, degraded: []report.Degradation{{Subject: "action.yml", Reason: "invalid argument"}}},
		},
		{
			name:    "offline, a file over the limit",
			own:     fstest.MapFS{"action.yml": {Data: []byte("runs: {using: node24, main: x.js}\n")}, "x.js": {Data: make([]byte, maxSourceBytes+1)}},
			offline: true,
			want:    want{own: &source{unread: []string{"x.js"}}, degraded: []report.Degradation{{Subject: "x.js", Reason: "it is over 16 MiB"}}},
		},
	}
	flat := func(s *document.Source) *source {
		if s == nil {
			return nil
		}
		out := &source{image: s.Image}
		for _, c := range s.Commands {
			out.commands = append(out.commands, fmt.Sprintf("%s:%d", c.File, c.Line))
		}
		out.unread = append(out.unread, s.Unread...)
		return out
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			client, _ := gitHub(t, "github.com", tt.remote.answer, func(map[string]string) int { return 0 })
			served := &contents{files: tt.files, status: tt.status}
			client.Transport = answering(client.Transport, served.answer)
			own := fstest.MapFS{}
			maps.Copy(own, tt.own)
			if len(tt.uses) > 0 {
				own[path.Join(model.WorkflowsDir, "ci.yml")] = &fstest.MapFile{Data: []byte(ciWorkflow(tt.uses...))}
			}
			in := analyzer.Input{Log: zerolog.Nop(), Files: fs.FS(own), Degraded: &analyzer.Degraded{}}
			if !tt.offline {
				in.Provider = client
			}
			doc, err := Load(in.Files)
			require.NoError(t, err)
			require.NoError(t, newImporter(in, doc, reading(need.Sources)).run(t.Context()))
			var sources map[string]source
			for key, s := range doc.ImportData.Sources {
				if sources == nil {
					sources = map[string]source{}
				}
				sources[key] = *flat(s)
			}
			assert.Equal(t, tt.want.sources, sources)
			assert.Equal(t, tt.want.own, flat(doc.ImportData.OwnSource))
			assert.Equal(t, tt.want.degraded, in.Degraded.List())
			assert.Equal(t, tt.want.asked, served.asked.Load())
		})
	}
}

func TestImportReaderReadSources(t *testing.T) {
	t.Parallel()
	client, _ := gitHub(t, "github.com", remoteFiles{}.answer, func(map[string]string) int { return 0 })
	served := &contents{status: http.StatusBadGateway}
	client.Transport = answering(client.Transport, served.answer)
	s, err := client.Session(t.Context())
	require.NoError(t, err)
	in := analyzer.Input{Degraded: &analyzer.Degraded{}}
	f := newImportReader(in, &document.Document{}, reading(need.Sources))
	src := &document.Source{}
	for i := range parallelSources * 4 {
		at := fetch{owner: "acme", repo: "a", commit: "def", path: fmt.Sprintf("%d.js", i)}
		f.sources = append(f.sources, sourceFile{fetch: at, source: src, address: at.path})
	}
	f.readSources(t.Context(), s)
	assert.Len(t, src.Unread, parallelSources*4)
	assert.LessOrEqual(t, served.asked.Load(), int64(parallelSources+maxLostAlone))
}

func TestReadFile(t *testing.T) {
	t.Parallel()
	type want struct {
		text  string
		error assert.ErrorAssertionFunc
	}
	tests := []struct {
		name   string
		status int
		body   string
		want   want
	}{
		{name: "a file, its path escaped", status: http.StatusOK, body: "x", want: want{text: "x", error: assert.NoError}},
		{name: "a file at the limit", status: http.StatusOK, body: strings.Repeat("x", maxSourceBytes), want: want{text: strings.Repeat("x", maxSourceBytes), error: assert.NoError}},
		{name: "a file over it", status: http.StatusOK, body: strings.Repeat("x", maxSourceBytes+1), want: want{error: errorContains("it is over 16 MiB")}},
		{name: "no file", status: http.StatusNotFound, want: want{error: func(t assert.TestingT, err error, _ ...any) bool { return assert.ErrorIs(t, err, fs.ErrNotExist) }}},
		{name: "a refusal", status: http.StatusForbidden, want: want{error: errorContains("403")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			client, _ := gitHub(t, "github.com", remoteFiles{}.answer, func(map[string]string) int { return 0 })
			var asked, accept string
			client.Transport = answering(client.Transport, func(req *http.Request) (int, string) {
				asked, accept = req.URL.RequestURI(), req.Header.Get("Accept")
				return tt.status, tt.body
			})
			s, err := client.Session(t.Context())
			require.NoError(t, err)
			text, err := readFile(t.Context(), s, fetch{owner: "acme", repo: "a", commit: "def", path: "a b/index.js"})
			tt.want.error(t, err)
			assert.Len(t, text, len(tt.want.text))
			assert.Equal(t, "/repos/acme/a/contents/a%20b/index.js?ref=def", asked)
			assert.Equal(t, "application/vnd.github.raw", accept)
		})
	}
}
