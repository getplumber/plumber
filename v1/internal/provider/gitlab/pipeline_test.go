package gitlab

import (
	"bytes"
	"io/fs"
	"maps"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
)

const (
	lintPath = "/api/v4/projects/1/ci/lint?content_ref=abc"
	rootPath = projectPath + "/repository/files/%2Egitlab-ci%2Eyml/raw?ref=abc"
)

func rawPath(project, file, ref string) string {
	file = strings.NewReplacer("/", "%2F", ".", "%2E", " ", "%20").Replace(file)
	return "/api/v4/projects/" + strings.ReplaceAll(project, "/", "%2F") + "/repository/files/" + file + "/raw?ref=" + ref
}

func lintBody(srv string) string {
	return `{"valid": true, "errors": [], "merged_yaml": "build:\n  image: alpine\n", "includes": [
	  {"type": "local", "location": "ci/a.yml", "blob": "` + srv + `/g/p/-/blob/abc/ci/a.yml", "raw": "` + srv + `/g/p/-/raw/abc/ci/a.yml"},
	  {"type": "local", "location": "ci/a.yml", "blob": "` + srv + `/g/p/-/blob/abc/ci/a.yml"},
	  {"type": "local", "location": "ci/gone.yml", "blob": "` + srv + `/g/p/-/blob/abc/ci/gone.yml"},
	  {"type": "file", "location": "t.yml", "blob": "` + srv + `/o/lib/-/blob/def/t.yml", "extra": {"project": "o/lib", "ref": "v1"}},
	  {"type": "local", "location": "n.yml", "blob": "` + srv + `/o/lib/-/blob/def/n%20x.yml", "context_project": "o/lib"},
	  {"type": "remote", "location": "` + srv + `/remote.yml", "raw": "` + srv + `/remote.yml"},
	  {"type": "template", "location": "Jobs/SAST.gitlab-ci.yml", "raw": "` + srv + `/tpl/SAST.gitlab-ci.yml"},
	  {"type": "remote", "location": "` + srv + `/missing.yml", "raw": "` + srv + `/missing.yml"},
	  {"type": "component", "location": "gitlab.com/c/sast/sast@1.0"},
	  {"type": "component", "location": "gitlab.com/c/dep/main@2.0"},
	  {"type": "component", "location": "gitlab.com/c/sast/sast@~latest"},
	  {"type": "component", "location": "gitlab.example.com/c/sast/sast@1.0"},
	  {"type": "component", "location": "sast"},
	  {"type": "local", "location": "x.yml", "blob": "https://elsewhere/g/p/-/blob/abc/x.yml"},
	  {"type": "project", "location": "y.yml"}
	]}`
}

func pipelineRoutes(srv string) map[string]route {
	routes := projectRoutes("", "abc")
	maps.Copy(routes, map[string]route{
		lintPath:                           {body: lintBody(srv)},
		rootPath:                           {body: "include: ci/a.yml\n"},
		rawPath("g/p", "ci/a.yml", "abc"):  {body: "a: {}\n"},
		rawPath("o/lib", "t.yml", "def"):   {body: "t: {}\n"},
		rawPath("o/lib", "n x.yml", "def"): {body: "n: {}\n"},
		"/remote.yml":                      {body: "r: {}\n", anonymous: true},
		"/tpl/SAST.gitlab-ci.yml":          {body: "sast: {}\n", anonymous: true},
		"/missing.yml":                     {status: http.StatusNotFound, anonymous: true},
		rawPath("c/sast", "templates/sast.yml", "1.0"):         {body: "s: {}\n"},
		rawPath("c/dep", "templates/main/template.yml", "2.0"): {body: "d: {}\n"},
	})
	return routes
}

func includeErr(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func TestClientPipeline(t *testing.T) {
	t.Parallel()
	type include struct {
		typ, file, data, err string
	}
	type want struct {
		project   model.Project
		path      string
		merged    string
		lintError string
		includes  []include
		root      string
		requests  []string
		error     string
	}
	tests := []struct {
		name   string
		routes func(srv string) map[string]route
		want   func(srv string) want
	}{
		{
			name:   "resolved pipeline and its includes, each read once",
			routes: pipelineRoutes,
			want: func(srv string) want {
				return want{
					project: model.Project{Host: "gitlab.com", RegistryHost: "registry.gitlab.com"},
					path:    ".gitlab-ci.yml",
					merged:  "build:\n  image: alpine\n",
					root:    "include: ci/a.yml\n",
					includes: []include{
						{typ: "local", file: "ci/a.yml", data: "a: {}\n"},
						{typ: "local", file: "ci/a.yml", data: "a: {}\n"},
						{typ: "local", file: "ci/gone.yml", err: "open g/p/ci/gone.yml: file does not exist"},
						{typ: "file", file: srv + "/o/lib/-/blob/def/t.yml", data: "t: {}\n"},
						{typ: "local", file: srv + "/o/lib/-/blob/def/n%20x.yml", data: "n: {}\n"},
						{typ: "remote", file: srv + "/remote.yml", data: "r: {}\n"},
						{typ: "template", file: srv + "/tpl/SAST.gitlab-ci.yml", data: "sast: {}\n"},
						{typ: "remote", file: srv + "/missing.yml", err: "read " + srv + "/missing.yml: 404 Not Found"},
						{typ: "component", file: "gitlab.com/c/sast/sast@1.0", data: "s: {}\n"},
						{typ: "component", file: "gitlab.com/c/dep/main@2.0", data: "d: {}\n"},
						{typ: "component", err: "component gitlab.com/c/sast/sast@~latest: version ~latest isn't read"},
						{typ: "component", err: "component gitlab.example.com/c/sast/sast@1.0 isn't on gitlab.com"},
						{typ: "component", err: "component sast has no project, name and version"},
						{typ: "local", err: "include https://elsewhere/g/p/-/blob/abc/x.yml isn't a file of " + srv},
						{typ: "project", err: "include project y.yml has no file to read"},
					},
					requests: []string{
						projectPath, commitPath("main"), lintPath, rootPath,
						rawPath("g/p", "ci/a.yml", "abc"), rawPath("g/p", "ci/gone.yml", "abc"),
						rawPath("o/lib", "t.yml", "def"), rawPath("o/lib", "n x.yml", "def"),
						"/remote.yml", "/tpl/SAST.gitlab-ci.yml", "/missing.yml",
						rawPath("c/sast", "templates/sast.yml", "1.0"),
						rawPath("c/sast", "templates/sast/template.yml", "1.0"),
						rawPath("c/dep", "templates/main.yml", "2.0"),
						rawPath("c/dep", "templates/main/template.yml", "2.0"),
					},
				}
			},
		},
		{
			name: "lint refused: no include read",
			routes: func(string) map[string]route {
				routes := projectRoutes("", "abc")
				routes[lintPath] = route{status: http.StatusForbidden, body: `{"message": "403 Forbidden"}`}
				routes[rootPath] = route{body: "build: {}\n"}
				return routes
			},
			want: func(string) want {
				return want{
					project: model.Project{Host: "gitlab.com", RegistryHost: "registry.gitlab.com"},
					path:    ".gitlab-ci.yml", root: "build: {}\n", lintError: "the lint API failed: ",
					requests: []string{projectPath, commitPath("main"), lintPath, rootPath},
				}
			},
		},
		{
			name: "invalid pipeline",
			routes: func(string) map[string]route {
				routes := projectRoutes("", "abc")
				routes[lintPath] = route{body: `{"valid": false, "errors": ["jobs:a config should be a hash", "b"]}`}
				routes[rootPath] = route{body: "a: 1\n"}
				return routes
			},
			want: func(string) want {
				return want{
					project: model.Project{Host: "gitlab.com", RegistryHost: "registry.gitlab.com"},
					path:    ".gitlab-ci.yml", root: "a: 1\n", lintError: "GitLab finds the pipeline invalid: jobs:a config should be a hash; b",
					requests: []string{projectPath, commitPath("main"), lintPath, rootPath},
				}
			},
		},
		{
			name: "custom CI file, and the registry the project names",
			routes: func(string) map[string]route {
				routes := projectRoutes("", "abc")
				routes[projectPath] = route{body: `{"id": 1, "default_branch": "main", "ci_config_path": "/ci/main.yml", "path_with_namespace": "G/p", "container_registry_image_prefix": " Registry.Example.com/g/p "}`}
				routes[lintPath] = route{body: `{"valid": true, "merged_yaml": "a: {}\n"}`}
				routes[rawPath("g/p", "ci/main.yml", "abc")] = route{body: "a: {}\n"}
				return routes
			},
			want: func(string) want {
				return want{
					project: model.Project{Path: "G/p", Host: "gitlab.com", RegistryHost: "registry.example.com"},
					path:    "ci/main.yml", root: "a: {}\n", merged: "a: {}\n",
					requests: []string{projectPath, commitPath("main"), lintPath, rawPath("g/p", "ci/main.yml", "abc")},
				}
			},
		},
		{
			name:   "project not found",
			routes: func(string) map[string]route { return nil },
			want: func(string) want {
				return want{error: "project g/p not found, or the token can't read it", requests: []string{projectPath}}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			routes := map[string]route{}
			srv, got := server(t, routes)
			maps.Copy(routes, tt.routes(srv.URL))
			want := tt.want(srv.URL)
			c := testClient(srv, &bytes.Buffer{}, "")
			p, err := c.Pipeline(t.Context())
			assert.ElementsMatch(t, want.requests, got.get(), "requests")
			if want.error != "" {
				require.EqualError(t, err, want.error)
				return
			}
			require.NoError(t, err)
			again, err := c.Pipeline(t.Context())
			require.NoError(t, err)
			assert.Same(t, p, again, "the pipeline is read once")
			assert.Equal(t, want.project, p.Project)
			assert.Equal(t, want.path, p.ConfigPath)
			assert.Equal(t, want.merged, string(p.Merged))
			if want.lintError == "" {
				require.NoError(t, p.LintError)
			} else {
				require.ErrorContains(t, p.LintError, want.lintError)
			}
			var includes []include
			for _, inc := range p.Includes {
				includes = append(includes, include{typ: inc.Type, file: inc.File, data: string(inc.Data), err: includeErr(inc.Err)})
			}
			assert.Equal(t, want.includes, includes)
			root, err := fs.ReadFile(p.Files, p.ConfigPath)
			require.NoError(t, err)
			assert.Equal(t, want.root, string(root))
			assert.Len(t, got.get(), len(want.requests), "the root file is read once")
		})
	}
}

func TestSplitBlob(t *testing.T) {
	t.Parallel()
	type want struct {
		project, sha, file string
		error              bool
	}
	tests := []struct {
		name string
		blob string
		want want
	}{
		{name: "file of a subgroup project", blob: "https://h/g/s/p/-/blob/abc/ci/a.yml", want: want{project: "g/s/p", sha: "abc", file: "ci/a.yml"}},
		{name: "escaped path", blob: "https://h/g/p/-/blob/abc/a%20b.yml", want: want{project: "g/p", sha: "abc", file: "a b.yml"}},
		{name: "other host", blob: "https://x/g/p/-/blob/abc/a.yml", want: want{error: true}},
		{name: "no blob part", blob: "https://h/g/p/a.yml", want: want{error: true}},
		{name: "no file", blob: "https://h/g/p/-/blob/abc", want: want{error: true}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			project, sha, file, err := splitBlob("https://h", tt.blob)
			assert.Equal(t, tt.want.error, err != nil, "error: %v", err)
			assert.Equal(t, tt.want, want{project: project, sha: sha, file: file, error: err != nil})
		})
	}
}
