package gitlab

import (
	"bytes"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/policy"
)

func TestRuns(t *testing.T) {
	t.Parallel()
	controls := []policy.Control{{Name: "container"}, {Name: "pipeline", Checks: []policy.Check{{Name: "debug_trace"}, {Name: collidingRefs}}}}
	type want struct {
		runs bool
	}
	tests := []struct {
		name     string
		controls []policy.Control
		want     want
	}{
		{name: "a control runs the check", controls: controls, want: want{runs: true}},
		{name: "no control runs it", controls: controls[:1]},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.runs, runs(tt.controls, collidingRefs))
		})
	}
}

func TestReaderPin(t *testing.T) {
	t.Parallel()
	srv, _ := server(t, projectRoutes())
	r := testReader(t, srv, &bytes.Buffer{})
	type want struct {
		pin pin
		ok  bool
	}
	tests := []struct {
		name    string
		include model.Include
		want    want
	}{
		{name: "a component's version", include: model.Include{Type: "component", Location: "gitlab.com/c/scan/scan@v1"}, want: want{pin: pin{"c/scan", "v1"}, ok: true}},
		{name: "a component on another host", include: model.Include{Type: "component", Location: "other.example/c/scan/scan@v1"}},
		{name: "a project file's ref", include: model.Include{Type: "file", Project: "g/lib", Ref: "main"}, want: want{pin: pin{"g/lib", "main"}, ok: true}},
		{name: "a project file with no ref", include: model.Include{Type: "file", Project: "g/lib"}},
		{name: "latest", include: model.Include{Type: "file", Project: "g/lib", Ref: "latest"}},
		{name: "HEAD", include: model.Include{Type: "file", Project: "g/lib", Ref: "HEAD"}},
		{name: "a commit", include: model.Include{Type: "file", Project: "g/lib", Ref: "0123456789abcdef0123456789abcdef01234567"}},
		{name: "a ref with no project", include: model.Include{Type: "file", Ref: "main"}},
		{name: "a template", include: model.Include{Type: "template", Location: "Jobs/SAST.gitlab-ci.yml"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p, ok := r.pin(tt.include)
			assert.Equal(t, tt.want, want{pin: p, ok: ok})
		})
	}
}

func TestReaderCollisions(t *testing.T) {
	t.Parallel()
	const lib = "/api/v4/projects/g%2Flib/repository/"
	routes := projectRoutes()
	routes[lib+"branches/both"] = route{body: `{"name": "both"}`}
	routes[lib+"tags/both"] = route{body: `{"name": "both"}`}
	routes[lib+"branches/main"] = route{body: `{"name": "main"}`}
	routes[lib+"branches/broken"] = route{status: http.StatusForbidden, body: `{"message": "403 Forbidden"}`}
	type want struct {
		collides []bool
		requests []string
		logs     string
	}
	tests := []struct {
		name     string
		includes []model.Include
		want     want
	}{
		{
			name: "each ref asked once, the tag only for a branch",
			includes: []model.Include{
				{Type: "file", Project: "g/lib", Ref: "both"},
				{Type: "file", Project: "g/lib", Ref: "both"},
				{Type: "file", Project: "g/lib", Ref: "main"},
				{Type: "file", Project: "g/lib", Ref: "v1"},
				{Type: "template", Location: "T.yml"},
			},
			want: want{
				collides: []bool{true, true, false, false, false},
				requests: []string{lib + "branches/both", lib + "branches/main", lib + "branches/v1", lib + "tags/both", lib + "tags/main"},
			},
		},
		{
			name:     "a failed request leaves the ref unchecked",
			includes: []model.Include{{Type: "file", Project: "g/lib", Ref: "broken"}},
			want:     want{collides: []bool{false}, requests: []string{lib + "branches/broken"}, logs: "gitlab: the ref broken of g/lib isn't checked for a tag and a branch of the same name"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv, got := server(t, routes)
			var logs bytes.Buffer
			r := testReader(t, srv, &logs)
			before := len(got.get())
			r.collisions(t.Context(), tt.includes)
			collides := make([]bool, len(tt.includes))
			for i, inc := range tt.includes {
				collides[i] = inc.Collides
			}
			assert.Equal(t, tt.want.collides, collides)
			assert.ElementsMatch(t, tt.want.requests, got.get()[before:])
			if tt.want.logs == "" {
				assert.Empty(t, logs.String())
			} else {
				assert.Contains(t, logs.String(), tt.want.logs)
			}
		})
	}
}
