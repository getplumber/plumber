package gitlab

import (
	"bytes"
	"cmp"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/provider"
	providergitlab "github.com/getplumber/plumber/v1/internal/provider/gitlab"
	"github.com/getplumber/plumber/v1/internal/report"
)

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
	var srv *httptest.Server
	srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
		write(t, w, strings.ReplaceAll(rt.body, "{srv}", srv.URL))
	}))
	srv.Start()
	t.Cleanup(srv.Close)
	return srv, got
}

const (
	graphqlPath = "/api/graphql"
	projectPath = "/api/v4/projects/g%2Fp"
)

const commitPath = projectPath + "/repository/commits/main"

func projectRoutes() map[string]route {
	return map[string]route{
		projectPath: {body: `{"id": 1, "default_branch": "main"}`},
		commitPath:  {body: `{"id": "abc"}`},
	}
}

func testInput(t *testing.T, srv *httptest.Server, logs *bytes.Buffer) analyzer.Input {
	t.Helper()
	c, err := providergitlab.New(zerolog.New(logs), "gitlab.com", "g/p", "")
	require.NoError(t, err)
	c.URL, c.Token, c.HTTP = srv.URL, "t", srv.Client()
	return analyzer.Input{Log: zerolog.New(logs), Provider: c}
}

func testReader(t *testing.T, srv *httptest.Server, logs *bytes.Buffer) *reader {
	t.Helper()
	r, err := newReader(t.Context(), testInput(t, srv, logs))
	require.NoError(t, err)
	return r
}

func TestNewReader(t *testing.T) {
	t.Parallel()
	type want struct {
		error string
		sha   string
	}
	tests := []struct {
		name     string
		routes   map[string]route
		provider provider.Provider
		want     want
	}{
		{name: "the provider's session", routes: projectRoutes(), want: want{sha: "abc"}},
		{name: "the session fails", want: want{error: "project g/p not found, or the token can't read it"}},
		{name: "not a GitLab connection", provider: forge("github"), want: want{error: "github gives no GitLab session"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv, _ := server(t, tt.routes)
			in := testInput(t, srv, &bytes.Buffer{})
			if tt.provider != nil {
				in.Provider = tt.provider
			}
			r, err := newReader(t.Context(), in)
			if tt.want.error != "" {
				require.EqualError(t, err, tt.want.error)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want.sha, r.s.SHA)
		})
	}
}

func TestReaderDescribe(t *testing.T) {
	t.Parallel()
	type want struct {
		project model.Project
	}
	tests := []struct {
		name    string
		project string
		want    want
	}{
		{
			name:    "the registry of the host",
			project: `{"id": 1, "default_branch": "main", "path_with_namespace": "g/p"}`,
			want:    want{project: model.Project{Path: "g/p", Host: "gitlab.com", RegistryHost: "registry.gitlab.com", DefaultBranch: "main"}},
		},
		{
			name:    "the registry the project names",
			project: `{"id": 1, "default_branch": "main", "path_with_namespace": "G/p", "container_registry_image_prefix": " Registry.Example.com/g/p "}`,
			want:    want{project: model.Project{Path: "G/p", Host: "gitlab.com", RegistryHost: "registry.example.com", DefaultBranch: "main"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			routes := projectRoutes()
			routes[projectPath] = route{body: tt.project}
			srv, _ := server(t, routes)
			assert.Equal(t, tt.want.project, testReader(t, srv, &bytes.Buffer{}).describe())
		})
	}
}

func TestReaderNoteRegistry(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		host      string
		anonymous bool
		want      []report.Degradation
	}{
		{name: "gitlab.com without a token", host: "gitlab.com", anonymous: true},
		{name: "another host with a token", host: "gitlab.corp.io"},
		{
			name: "another host without a token", host: "gitlab.corp.io", anonymous: true,
			want: []report.Degradation{{Subject: "the address of the container registry", Reason: "GitLab doesn't show it without a token, so registry.gitlab.corp.io is used"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv, _ := server(t, projectRoutes())
			r := testReader(t, srv, &bytes.Buffer{})
			r.degraded, r.s.Anonymous, r.s.Host = &analyzer.Degraded{}, tt.anonymous, tt.host
			r.noteRegistry()
			assert.Equal(t, tt.want, r.degraded.List())
		})
	}
}
