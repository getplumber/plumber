package gitlab

import (
	"bytes"
	"maps"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/report"
)

func TestLookupOf(t *testing.T) {
	t.Parallel()
	type want struct {
		lookup lookup
		ok     bool
	}
	tests := []struct {
		name    string
		include model.ResolvedInclude
		want    want
	}{
		{name: "a component", include: model.ResolvedInclude{Type: "component", Project: "c/scan", Ref: "1.0"}, want: want{lookup: lookup{project: "c/scan"}, ok: true}},
		{name: "a component the reader doesn't read", include: model.ResolvedInclude{Type: "component", Location: "other.example/c/scan/scan@1.0"}},
		{name: "a project file pinned name@version", include: model.ResolvedInclude{Type: "file", Project: "g/lib", Ref: "lib@1.0"}, want: want{lookup: lookup{project: "g/lib", prefix: "lib@"}, ok: true}},
		{name: "a project file pinned to a branch", include: model.ResolvedInclude{Type: "file", Project: "g/lib", Ref: "main"}},
		{name: "a project file with two @", include: model.ResolvedInclude{Type: "file", Project: "g/lib", Ref: "a@b@1"}},
		{name: "a template", include: model.ResolvedInclude{Type: "template", Project: "g/lib", Location: "Jobs/SAST.gitlab-ci.yml"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			l, ok := lookupOf(&tt.include)
			assert.Equal(t, tt.want, want{lookup: l, ok: ok})
		})
	}
}

func TestReaderLatestVersions(t *testing.T) {
	t.Parallel()
	const tags = "/api/v4/projects/g%2Flib/repository/tags"
	const catalog = `{"data": {"ciCatalogResource": {"versions": {"nodes": [
		{"name": "1.10.0", "components": {"nodes": [{"name": "build"}]}},
		{"name": "1.9.0", "components": {"nodes": [{"name": "build"}, {"name": "scan"}]}},
		{"name": "1.2.0", "components": {"nodes": [{"name": "scan"}]}}
	]}}}}`
	type want struct {
		latest   []string
		requests []string
		logs     string
		degraded []report.Degradation
	}
	tests := []struct {
		name     string
		routes   map[string]route
		includes []model.ResolvedInclude
		want     want
	}{
		{
			name: "each project asked once",
			routes: map[string]route{
				graphqlPath:                             {body: catalog},
				tags + "?per_page=100&search=%5Elib%40": {body: `[{"name": "lib@1.2.0"}, {"name": "lib@1.10.0"}, {"name": "lib@"}, {"name": "other"}]`},
			},
			includes: []model.ResolvedInclude{
				{Type: "component", Location: "gitlab.com/c/ci/scan@1.2.0", Project: "c/ci", Ref: "1.2.0"},
				{Type: "component", Location: "gitlab.com/c/ci/build@1.9.0", Project: "c/ci", Ref: "1.9.0"},
				{Type: "file", Project: "g/lib", Ref: "lib@1.2.0"},
				{Type: "file", Project: "g/lib", Ref: "lib@1.0.0"},
				{Type: "file", Project: "g/lib", Ref: "main"},
			},
			want: want{
				latest:   []string{"1.9.0", "1.10.0", "1.10.0", "1.10.0", ""},
				requests: []string{graphqlPath, tags + "?per_page=100&search=%5Elib%40"},
			},
		},
		{
			name:     "a project not in the catalog",
			routes:   map[string]route{graphqlPath: {body: `{"data": {"ciCatalogResource": null}}`}},
			includes: []model.ResolvedInclude{{Type: "component", Location: "gitlab.com/c/ci/scan@1.0", Project: "c/ci", Ref: "1.0"}},
			want:     want{latest: []string{""}, requests: []string{graphqlPath}},
		},
		{
			name:     "a component that isn't published, or that the catalog hides",
			routes:   map[string]route{graphqlPath: {body: `{"errors": [{"message": "The resource that you are attempting to access does not exist or you don't have permission to perform this action"}]}`}},
			includes: []model.ResolvedInclude{{Type: "component", Location: "gitlab.com/c/ci/scan@1.0", Project: "c/ci", Ref: "1.0"}},
			want:     want{latest: []string{""}, requests: []string{graphqlPath}},
		},
		{
			name:     "a failed catalog query",
			routes:   map[string]route{graphqlPath: {status: http.StatusBadRequest, body: `{"errors": [{"message": "bad"}]}`}},
			includes: []model.ResolvedInclude{{Type: "component", Location: "gitlab.com/c/ci/scan@1.0", Project: "c/ci", Ref: "1.0"}},
			want: want{
				latest: []string{""}, requests: []string{graphqlPath},
				logs: "gitlab: the versions of c/ci aren't read, so its includes aren't checked for a newer one", degraded: []report.Degradation{{Subject: "the versions of c/ci", Reason: "call failed (400)"}},
			},
		},
		{
			name:     "a catalog query refused in a 200 answer",
			routes:   map[string]route{graphqlPath: {body: `{"errors": [{"message": "too complex"}]}`}},
			includes: []model.ResolvedInclude{{Type: "component", Location: "gitlab.com/c/ci/scan@1.0", Project: "c/ci", Ref: "1.0"}},
			want: want{
				latest: []string{""}, requests: []string{graphqlPath},
				logs: "gitlab: the versions of c/ci aren't read", degraded: []report.Degradation{{Subject: "the versions of c/ci", Reason: "GraphQL query refused: too complex"}},
			},
		},
		{
			name: "a tag listing that fails on its second page",
			routes: map[string]route{
				tags + "?per_page=100&search=%5Elib%40": {
					body:   `[{"name": "lib@1.5.0"}]`,
					header: map[string]string{"X-Next-Page": "2", "Link": "<http://x/api/v4/projects/g%2Flib/repository/tags?page=2&per_page=100&search=%5Elib%40>; rel=\"next\""},
				},
				tags + "?page=2&per_page=100&search=%5Elib%40": {status: http.StatusForbidden, body: `{"message": "403 Forbidden"}`},
			},
			includes: []model.ResolvedInclude{{Type: "file", Project: "g/lib", Ref: "lib@1.0.0"}},
			want: want{
				latest:   []string{""},
				requests: []string{tags + "?per_page=100&search=%5Elib%40", tags + "?page=2&per_page=100&search=%5Elib%40"},
				logs:     "gitlab: the versions of g/lib aren't read",
				degraded: []report.Degradation{{Subject: "the versions of g/lib", Reason: "missing right"}},
			},
		},
		{
			name:     "a failed tag listing",
			routes:   map[string]route{tags + "?per_page=100&search=%5Elib%40": {status: http.StatusForbidden, body: `{"message": "403 Forbidden"}`}},
			includes: []model.ResolvedInclude{{Type: "file", Project: "g/lib", Ref: "lib@1.0"}},
			want: want{
				latest: []string{""}, requests: []string{tags + "?per_page=100&search=%5Elib%40"},
				logs: "gitlab: the versions of g/lib aren't read", degraded: []report.Degradation{{Subject: "the versions of g/lib", Reason: "missing right"}},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			routes := projectRoutes()
			maps.Copy(routes, tt.routes)
			srv, got := server(t, routes)
			var logs bytes.Buffer
			r := testReader(t, srv, &logs)
			before := len(got.get())
			r.degraded = &analyzer.Degraded{}
			r.latestVersions(t.Context(), tt.includes)
			assert.Equal(t, tt.want.degraded, r.degraded.List())
			latest := make([]string, len(tt.includes))
			for i, inc := range tt.includes {
				latest[i] = inc.Plumber.Latest
			}
			assert.Equal(t, tt.want.latest, latest)
			assert.ElementsMatch(t, tt.want.requests, got.get()[before:])
			if tt.want.logs == "" {
				assert.Empty(t, logs.String())
			} else {
				assert.Contains(t, logs.String(), tt.want.logs)
			}
		})
	}
}

func TestComponentName(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		include model.ResolvedInclude
		want    string
	}{
		{name: "a component", include: model.ResolvedInclude{Type: "component", Location: "gitlab.com/c/ci/scan@1.2.0"}, want: "scan"},
		{name: "a project file", include: model.ResolvedInclude{Type: "file", Location: "scan@1.yml"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, componentName(&tt.include))
		})
	}
}
