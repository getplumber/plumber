package gitlab

import (
	"bytes"
	"io"
	"io/fs"
	"net/http"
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
			routes := projectRoutes("", "abc")
			routes[rawPath("g/p", "ci/a.yml", "abc")] = tt.route
			srv, _ := server(t, routes)
			c := testClient(srv, &bytes.Buffer{}, "")
			s, err := c.session(t.Context())
			require.NoError(t, err)
			for range 2 {
				f, err := (repoFS{ctx: t.Context(), s: s}).Open(tt.file)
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
			assert.Equal(t, int64(2+tt.want.requests), c.requests.Load())
		})
	}
}

//nolint:paralleltest // sandbox sets the git variables, which forbids t.Parallel
func TestSessionCheckout(t *testing.T) {
	sandbox(t)
	url, sha := remote(t, map[string]string{".gitlab-ci.yml": "include: ci/a.yml\n", "ci/a.yml": "a: {}\n", "src/main.go": "package main\n"})
	type want struct {
		root, include string
		includeErr    string
		requests      []string
	}
	tests := []struct {
		name  string
		clone string
		want  want
	}{
		{
			name:  "own files from the clone",
			clone: url,
			want: want{
				root: "include: ci/a.yml\n", include: "a: {}\n", includeErr: "open g/p/ci/gone.yml: file does not exist",
				requests: []string{projectPath, commitPath("main"), "/api/v4/projects/1/ci/lint?content_ref=" + sha},
			},
		},
		{
			name:  "a clone that fails falls back to the API",
			clone: "file:///nowhere",
			want: want{
				root: "root\n", include: "api\n", includeErr: "open g/p/ci/gone.yml: file does not exist",
				requests: []string{
					projectPath, commitPath("main"), "/api/v4/projects/1/ci/lint?content_ref=" + sha,
					rawPath("g/p", ".gitlab-ci.yml", sha), rawPath("g/p", "ci/a.yml", sha), rawPath("g/p", "ci/gone.yml", sha),
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			routes := projectRoutes("", sha)
			srv, got := server(t, routes)
			blob := srv.URL + "/g/p/-/blob/" + sha + "/"
			routes["/api/v4/projects/1/ci/lint?content_ref="+sha] = route{body: `{"valid": true, "merged_yaml": "a: {}\n", "includes": [
			  {"type": "local", "location": "ci/a.yml", "blob": "` + blob + `ci/a.yml"},
			  {"type": "local", "location": "ci/gone.yml", "blob": "` + blob + `ci/gone.yml"}]}`}
			routes[rawPath("g/p", ".gitlab-ci.yml", sha)] = route{body: "root\n"}
			routes[rawPath("g/p", "ci/a.yml", sha)] = route{body: "api\n"}
			c := testClient(srv, &bytes.Buffer{}, "")
			c.CloneURL = tt.clone
			t.Cleanup(func() { assert.NoError(t, c.Close()) })
			p, err := c.Pipeline(t.Context())
			require.NoError(t, err)
			require.Len(t, p.Includes, 2)
			assert.Equal(t, tt.want.include, string(p.Includes[0].Data))
			require.EqualError(t, p.Includes[1].Err, tt.want.includeErr)
			root, err := fs.ReadFile(p.Files, p.ConfigPath)
			require.NoError(t, err)
			assert.Equal(t, tt.want.root, string(root))
			assert.ElementsMatch(t, tt.want.requests, got.get())
		})
	}
}

func TestNotExist(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, project, file string
		want                string
	}{
		{name: "a file of a project", project: "g/p", file: "ci/a.yml", want: "open g/p/ci/a.yml: file does not exist"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := notExist(tt.project, tt.file)
			require.ErrorIs(t, err, fs.ErrNotExist)
			assert.EqualError(t, err, tt.want)
		})
	}
}
