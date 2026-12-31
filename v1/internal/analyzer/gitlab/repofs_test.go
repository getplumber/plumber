package gitlab

import (
	"bytes"
	"io"
	"io/fs"
	"net/http"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRepoFSOpen(t *testing.T) {
	t.Parallel()
	type want struct {
		data     string
		error    string
		requests int
	}
	tests := []struct {
		name  string
		file  string
		route route
		want  want
	}{
		{name: "file, read once", file: "ci/a.yml", route: route{body: "a: {}\n"}, want: want{data: "a: {}\n", requests: 1}},
		{name: "missing file", file: "ci/a.yml", route: route{status: http.StatusNotFound}, want: want{error: "open g/p/ci/a.yml: file does not exist", requests: 1}},
		{
			name: "refused", file: "ci/a.yml", route: route{status: http.StatusForbidden, body: `{"message": "403 Forbidden"}`},
			want: want{error: "read ci/a.yml of g/p: ", requests: 1},
		},
		{name: "invalid path", file: "/ci/a.yml", want: want{error: "open /ci/a.yml: invalid argument"}},
		{name: "root", file: ".", want: want{error: "open .: invalid argument"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			routes := projectRoutes()
			routes[rawPath("g/p", "ci/a.yml", "abc")] = tt.route
			srv, got := server(t, routes)
			r := testReader(t, srv, &bytes.Buffer{})
			for range 2 {
				f, err := r.repository(t.Context(), "g/p", "abc").Open(tt.file)
				if tt.want.error != "" {
					require.ErrorContains(t, err, tt.want.error)
					continue
				}
				require.NoError(t, err)
				data, err := io.ReadAll(f)
				require.NoError(t, err)
				require.NoError(t, f.Close())
				assert.Equal(t, tt.want.data, string(data))
			}
			assert.Len(t, got.get(), 2+tt.want.requests)
		})
	}
}

func TestRepoFSReadDir(t *testing.T) {
	t.Parallel()
	const tree = projectPath + "/repository/tree?path=ci&per_page=100&ref=abc"
	type want struct {
		entries  []string
		error    string
		requests int
	}
	tests := []struct {
		name      string
		dir       string
		read      int
		anonymous bool
		route     route
		want      want
	}{
		{name: "files and folders, listed once", dir: "ci", route: route{body: `[{"name": "x", "type": "tree"}, {"name": "a.yml", "type": "blob"}]`}, want: want{entries: []string{"- a.yml", "d x/"}, requests: 1}},
		{name: "a folder that isn't there", dir: "ci", route: route{status: http.StatusNotFound}, want: want{error: "open ci: file does not exist", requests: 1}},
		{name: "refused", dir: "ci", route: route{status: http.StatusForbidden, body: `{"message": "403 Forbidden"}`}, want: want{error: "list ci of g/p: ", requests: 1}},
		{name: "too many folders", dir: "ci", read: maxFolders, want: want{error: "too many folders to list"}},
		{name: "too many folders without a token", dir: "ci", read: maxPublicFolders, anonymous: true, want: want{error: "too many folders to list"}},
		{name: "invalid path", dir: "/ci", want: want{error: "open /ci: invalid argument"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			routes := projectRoutes()
			routes[tree] = tt.route
			srv, got := server(t, routes)
			r := testReader(t, srv, &bytes.Buffer{})
			r.s.Anonymous = tt.anonymous
			files := r.repository(t.Context(), "g/p", "abc")
			for i := range tt.read {
				files.listed[strconv.Itoa(i)] = nil
			}
			for range 2 {
				entries, err := files.ReadDir(tt.dir)
				if tt.want.error != "" {
					require.ErrorContains(t, err, tt.want.error)
					continue
				}
				require.NoError(t, err)
				var names []string
				for _, e := range entries {
					names = append(names, fs.FormatDirEntry(e))
				}
				assert.Equal(t, tt.want.entries, names)
			}
			assert.Len(t, got.get(), 2+tt.want.requests)
		})
	}
}

func TestURLFSOpen(t *testing.T) {
	t.Parallel()
	srv, _ := server(t, map[string]route{projectPath: projectRoutes()[projectPath], commitPath: projectRoutes()[commitPath], "/ci.yml": {body: "a: {}\n", anonymous: true}})
	files := urlFS{ctx: t.Context(), r: testReader(t, srv, &bytes.Buffer{}), url: srv.URL + "/ci.yml"}
	tests := []struct {
		name  string
		file  string
		want  string
		error assert.ErrorAssertionFunc
	}{
		{name: "the CI file", file: ConfigPath, want: "a: {}\n", error: assert.NoError},
		{name: "a file next to it", file: "b.yml", error: assert.Error},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			data, err := fs.ReadFile(files, tt.file)
			tt.error(t, err)
			assert.Equal(t, tt.want, string(data))
			f, err := files.Open(tt.file)
			tt.error(t, err)
			if f != nil {
				require.NoError(t, f.Close())
			}
		})
	}
}
