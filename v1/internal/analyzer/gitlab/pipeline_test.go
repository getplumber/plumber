package gitlab

import (
	"bytes"
	"maps"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	gitlab "gitlab.com/gitlab-org/api/client-go"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	providergitlab "github.com/getplumber/plumber/v1/internal/provider/gitlab"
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
	  {"type": "local", "location": "templates/_base.yml"},
	  {"type": "component", "location": "gitlab.com/c/sast/sast@3"},
	  {"type": "component", "location": "gitlab.com/o/lib/scan@v1", "blob": "` + srv + `/o/lib/-/blob/def/t.yml"},
	  {"type": "component", "location": "gitlab.example.com/c/sast/sast@1.0"},
	  {"type": "component", "location": "sast"},
	  {"type": "local", "location": "x.yml", "blob": "https://elsewhere/g/p/-/blob/abc/x.yml"},
	  {"type": "project", "location": "y.yml"}
	]}`
}

func pipelineRoutes(srv string) map[string]route {
	routes := projectRoutes()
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
		graphqlPath: {body: `{"data": {"ciCatalogResource": {"versions": {"nodes": [
			{"name": "2.0.0-rc1", "components": {"nodes": [{"name": "sast"}]}},
			{"name": "1.6.0", "components": {"nodes": [{"name": "iac"}]}},
			{"name": "1.5.0", "components": {"nodes": [{"name": "sast"}]}}
		]}}}}`},
		rawPath("c/sast", "templates/sast.yml", "1.5.0"):  {body: "l: {}\n"},
		rawPath("c/sast", "templates/_base.yml", "1.5.0"): {body: "base: {}\n"},
	})
	return routes
}

func includeErr(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func TestReadPipeline(t *testing.T) {
	t.Parallel()
	type include struct {
		typ, file, data, err, pin string
		own                       bool
	}
	type want struct {
		path      string
		merged    string
		lintError string
		includes  []include
		root      string
		requests  []string
		error     string
	}
	tests := []struct {
		name      string
		routes    func(srv string) map[string]route
		anonymous bool
		want      func(srv string) want
	}{
		{
			name:   "resolved pipeline and its includes, each read once",
			routes: pipelineRoutes,
			want: func(srv string) want {
				return want{
					path:   ".gitlab-ci.yml",
					merged: "build:\n  image: alpine\n",
					root:   "include: ci/a.yml\n",
					includes: []include{
						{typ: "local", file: "ci/a.yml", data: "a: {}\n", own: true},
						{typ: "local", file: "ci/a.yml", data: "a: {}\n", own: true},
						{typ: "local", file: "ci/gone.yml", err: "open g/p/ci/gone.yml: file does not exist", own: true},
						{typ: "file", file: srv + "/o/lib/-/blob/def/t.yml", data: "t: {}\n", pin: "o/lib@v1"},
						{typ: "local", file: srv + "/o/lib/-/blob/def/n%20x.yml", data: "n: {}\n"},
						{typ: "remote", file: srv + "/remote.yml", data: "r: {}\n"},
						{typ: "template", file: srv + "/tpl/SAST.gitlab-ci.yml", data: "sast: {}\n"},
						{typ: "remote", file: srv + "/missing.yml", err: "read " + srv + "/missing.yml: 404 Not Found"},
						{typ: "component", file: "gitlab.com/c/sast/sast@1.0", data: "s: {}\n", pin: "c/sast@1.0"},
						{typ: "component", file: "gitlab.com/c/dep/main@2.0", data: "d: {}\n", pin: "c/dep@2.0"},
						{typ: "component", file: "gitlab.com/c/sast/sast@~latest", data: "l: {}\n", pin: "c/sast@~latest"},
						{typ: "local", file: "gitlab.com/c/sast/sast@~latest", data: "base: {}\n"},
						{typ: "component", file: "gitlab.com/c/sast/sast@3", err: "open c/sast/templates/sast/template.yml: file does not exist", pin: "c/sast@3"},
						{typ: "component", file: srv + "/o/lib/-/blob/def/t.yml", data: "t: {}\n", pin: "o/lib@v1"},
						{typ: "component", err: "component gitlab.example.com/c/sast/sast@1.0 isn't on gitlab.com"},
						{typ: "component", err: "component sast has no project, name and version"},
						{typ: "local", err: "include https://elsewhere/g/p/-/blob/abc/x.yml isn't a file of " + srv},
						{typ: "project", err: "include project y.yml has no file to read"},
					},
					requests: []string{
						projectPath, commitPath, lintPath, rootPath,
						rawPath("g/p", "ci/a.yml", "abc"), rawPath("g/p", "ci/gone.yml", "abc"),
						rawPath("o/lib", "t.yml", "def"), rawPath("o/lib", "n x.yml", "def"),
						"/remote.yml", "/tpl/SAST.gitlab-ci.yml", "/missing.yml",
						rawPath("c/sast", "templates/sast.yml", "1.0"),
						rawPath("c/sast", "templates/sast/template.yml", "1.0"),
						graphqlPath, graphqlPath,
						rawPath("c/sast", "templates/sast.yml", "1.5.0"),
						rawPath("c/sast", "templates/sast/template.yml", "1.5.0"),
						rawPath("c/sast", "templates/_base.yml", "1.5.0"),
						rawPath("c/sast", "templates/sast.yml", "3"),
						rawPath("c/sast", "templates/sast/template.yml", "3"),
						rawPath("c/dep", "templates/main.yml", "2.0"),
						rawPath("c/dep", "templates/main/template.yml", "2.0"),
					},
				}
			},
		},
		{
			name: "lint refused: no include read",
			routes: func(string) map[string]route {
				routes := projectRoutes()
				routes[lintPath] = route{status: http.StatusForbidden, body: `{"message": "403 Forbidden"}`}
				routes[rootPath] = route{body: "build: {}\n"}
				return routes
			},
			want: func(string) want {
				return want{
					path: ".gitlab-ci.yml", root: "build: {}\n", lintError: "the lint API failed: ",
					requests: []string{projectPath, commitPath, lintPath, rootPath},
				}
			},
		},
		{
			name: "invalid pipeline",
			routes: func(string) map[string]route {
				routes := projectRoutes()
				routes[lintPath] = route{body: `{"valid": false, "errors": ["jobs:a config should be a hash", "b"]}`}
				routes[rootPath] = route{body: "a: 1\n"}
				return routes
			},
			want: func(string) want {
				return want{
					path: ".gitlab-ci.yml", root: "a: 1\n", lintError: "GitLab finds the pipeline invalid: jobs:a config should be a hash; b",
					requests: []string{projectPath, commitPath, lintPath, rootPath},
				}
			},
		},
		{
			name: "resolved pipeline refused without a token",
			routes: func(string) map[string]route {
				routes := projectRoutes()
				routes[lintPath] = route{status: http.StatusUnauthorized, body: `{"message": "no"}`}
				routes[rootPath] = route{body: "a: 1\n"}
				return routes
			},
			anonymous: true,
			want: func(string) want {
				return want{
					path: ".gitlab-ci.yml", root: "a: 1\n", lintError: "needs a token",
					requests: []string{projectPath, commitPath, lintPath, rootPath},
				}
			},
		},
		{
			name: "invalid pipeline without a token",
			routes: func(string) map[string]route {
				routes := projectRoutes()
				routes[lintPath] = route{body: `{"valid": false, "errors": ["Project g/ci not found or access denied!"]}`}
				routes[rootPath] = route{body: "a: 1\n"}
				return routes
			},
			anonymous: true,
			want: func(string) want {
				return want{
					path: ".gitlab-ci.yml", root: "a: 1\n", lintError: "GitLab finds the pipeline invalid without a token: Project g/ci not found or access denied!",
					requests: []string{projectPath, commitPath, lintPath, rootPath},
				}
			},
		},
		{
			name: "an include the token can't read",
			routes: func(string) map[string]route {
				routes := projectRoutes()
				routes[lintPath] = route{body: `{"valid": false, "errors": ["Project ` + "`g/ci`" + ` not found or access denied! Make sure any includes in the pipeline configuration are correctly defined."]}`}
				routes[rootPath] = route{body: "a: 1\n"}
				return routes
			},
			want: func(string) want {
				return want{
					path: ".gitlab-ci.yml", root: "a: 1\n", lintError: "GitLab can't read an include of the pipeline with this token: Project `g/ci` not found",
					requests: []string{projectPath, commitPath, lintPath, rootPath},
				}
			},
		},
		{
			name: "CI file in another project: lint can't read it, so it isn't asked",
			routes: func(string) map[string]route {
				routes := projectRoutes()
				routes[projectPath] = route{body: `{"id": 1, "default_branch": "main", "ci_config_path": "ci/main.yml@o/ci"}`}
				routes[rawPath("o/ci", "ci/main.yml", "HEAD")] = route{body: "a: {}\n"}
				return routes
			},
			want: func(string) want {
				return want{
					path: "ci/main.yml@o/ci", root: "a: {}\n", lintError: "GitLab doesn't resolve a CI file kept outside the project",
					requests: []string{projectPath, commitPath, rawPath("o/ci", "ci/main.yml", "HEAD")},
				}
			},
		},
		{
			name: "custom CI file",
			routes: func(string) map[string]route {
				routes := projectRoutes()
				routes[projectPath] = route{body: `{"id": 1, "default_branch": "main", "ci_config_path": "/ci/main.yml"}`}
				routes[lintPath] = route{body: `{"valid": true, "merged_yaml": "a: {}\n"}`}
				routes[rawPath("g/p", "ci/main.yml", "abc")] = route{body: "a: {}\n"}
				return routes
			},
			want: func(string) want {
				return want{
					path: "ci/main.yml", root: "a: {}\n", merged: "a: {}\n",
					requests: []string{projectPath, commitPath, lintPath, rawPath("g/p", "ci/main.yml", "abc")},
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
			r, err := newReader(t.Context(), testInput(t, srv, &bytes.Buffer{}))
			if want.error != "" {
				require.EqualError(t, err, want.error)
				assert.ElementsMatch(t, want.requests, got.get(), "requests")
				return
			}
			require.NoError(t, err)
			r.s.Anonymous = tt.anonymous
			p := r.readPipeline(t.Context())
			root, err := p.ReadConfig()
			require.NoError(t, err)
			assert.Equal(t, want.root, string(root))
			assert.ElementsMatch(t, want.requests, got.get(), "requests")
			assert.Equal(t, want.path, p.ConfigPath)
			assert.Equal(t, want.merged, string(p.Merged))
			if want.lintError == "" {
				require.NoError(t, p.LintError)
			} else {
				require.ErrorContains(t, p.LintError, want.lintError)
			}
			var includes []include
			for _, inc := range p.Includes {
				var pin string
				if inc.Project != "" {
					pin = inc.Project + "@" + inc.Ref
				}
				includes = append(includes, include{typ: inc.Type, file: inc.Plumber.ReportedFile, data: string(inc.Plumber.Data), err: includeErr(inc.Plumber.Err), pin: pin, own: inc.Plumber.InProject})
			}
			assert.Equal(t, want.includes, includes)
			_, err = p.ReadConfig()
			require.NoError(t, err)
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

func TestIncludeOrigins(t *testing.T) {
	t.Parallel()
	type want struct {
		origins []model.Origin
	}
	blob := func(project, sha string) string { return "https://h/" + project + "/-/blob/" + sha + "/f.yml" }
	tests := []struct {
		name string
		list []gitlab.Include
		want want
	}{
		{
			name: "an include of the project is its own origin, a file type is a project include",
			list: []gitlab.Include{
				{Type: "template", Location: "Jobs/SAST.gitlab-ci.yml", ContextProject: "G/P"},
				{Type: "file", Location: "/ci.yml", Blob: blob("o/t", "s1"), ContextProject: "g/p"},
			},
			want: want{origins: []model.Origin{{Kind: "template", Location: "Jobs/SAST.gitlab-ci.yml"}, {Kind: "project", Location: "/ci.yml"}}},
		},
		{
			name: "a nested include takes the origin of the include that pulls it in, at any depth",
			list: []gitlab.Include{
				{Type: "component", Location: "h/o/c/scan@1", Blob: blob("o/c", "s1"), ContextProject: "g/p"},
				{Type: "local", Location: "/inner.yml", Blob: blob("o/c", "s1"), ContextProject: "o/c", ContextSHA: "s1"},
				{Type: "file", Location: "/deep.yml", Blob: blob("o/d", "s2"), ContextProject: "o/c", ContextSHA: "s1"},
				{Type: "local", Location: "/deeper.yml", Blob: blob("o/d", "s2"), ContextProject: "o/d", ContextSHA: "s2"},
			},
			want: want{origins: []model.Origin{
				{Kind: "component", Location: "h/o/c/scan@1"},
				{Kind: "component", Location: "h/o/c/scan@1"},
				{Kind: "component", Location: "h/o/c/scan@1"},
				{Kind: "component", Location: "h/o/c/scan@1"},
			}},
		},
		{
			name: "a nested include with no include to pull it in is its own origin",
			list: []gitlab.Include{{Type: "remote", Location: "https://x/a.yml", ContextProject: "o/gone", ContextSHA: "s"}},
			want: want{origins: []model.Origin{{Kind: "remote", Location: "https://x/a.yml"}}},
		},
		{
			name: "an include with no context project, after a template with no blob, is its own origin",
			list: []gitlab.Include{
				{Type: "template", Location: "Jobs/SAST.gitlab-ci.yml"},
				{Type: "remote", Location: "https://x/a.yml"},
			},
			want: want{origins: []model.Origin{{Kind: "template", Location: "Jobs/SAST.gitlab-ci.yml"}, {Kind: "remote", Location: "https://x/a.yml"}}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.origins, includeOrigins(tt.list, "g/p", "https://h"))
		})
	}
}

func TestReaderExternalConfig(t *testing.T) {
	t.Parallel()
	type want struct {
		external bool
		path     string
		address  string
		origin   model.Origin
	}
	tests := []struct {
		name string
		path string
		want want
	}{
		{name: "a file of the project", path: ".gitlab-ci.yml"},
		{name: "a file of the project with an @ after another extension", path: "ci/build.txt@x"},
		{
			name: "a file of another project", path: "ci/a.yml@g/lib",
			want: want{external: true, path: "ci/a.yml", address: "https://h/g/lib/-/blob/HEAD/b.yml", origin: model.Origin{Kind: "project", Location: "ci/a.yml", Project: "g/lib"}},
		},
		{
			name: "a file of another project at a ref", path: "/a.yaml@g/s/lib:release/1",
			want: want{external: true, path: "a.yaml", address: "https://h/g/s/lib/-/blob/release/1/b.yml", origin: model.Origin{Kind: "project", Location: "a.yaml", Project: "g/s/lib", Ref: "release/1"}},
		},
		{
			name: "a URL", path: "https://x.io/ci@1.yml",
			want: want{external: true, path: ".gitlab-ci.yml", address: "https://x.io/ci@1.yml", origin: model.Origin{Kind: "remote", Location: "https://x.io/ci@1.yml"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r := &reader{s: &providergitlab.Session{URL: "https://h"}}
			got := want{}
			if e := r.externalConfig(t.Context(), tt.path); e != nil {
				got = want{external: true, path: e.Path, address: e.Address("b.yml"), origin: e.Origin}
			}
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestHiddenInclude(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		message string
		want    bool
	}{
		{name: "a project", message: "Project `g/ci` not found or access denied! Make sure any includes in the pipeline configuration are correctly defined.", want: true},
		{name: "a component", message: "Component 'gitlab.com/g/ci/scan@1.0.0' - project does not exist or you don't have sufficient permissions", want: true},
		{name: "a component that doesn't exist", message: "Component 'gitlab.com/g/ci/scan@1.0.0' - content not found"},
		{name: "a wrong job", message: "jobs:a config should be a hash"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, hiddenInclude(tt.message))
		})
	}
}
