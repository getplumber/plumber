package gitlab

import (
	"bytes"
	"slices"
	"sync"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
)

func TestFetchedDocument(t *testing.T) {
	t.Parallel()
	type want struct {
		error   assert.ErrorAssertionFunc
		project *model.Project
		scripts map[string][]string
	}
	tests := []struct {
		name    string
		fetched fetched
		want    want
	}{
		{
			name:    "the project goes on the document",
			fetched: fetched{pipeline: resolved("build:\n  script: x\n"), project: &model.Project{Path: "acme/app"}},
			want:    want{error: assert.NoError, project: &model.Project{Path: "acme/app"}},
		},
		{
			name:    "no project, offline or not needed",
			fetched: fetched{pipeline: resolved("build:\n  script: x\n")},
			want:    want{error: assert.NoError},
		},
		{
			name:    "the scripts the jobs run",
			fetched: fetched{pipeline: resolved("build:\n  script: ./gone.sh\n"), scripts: true},
			want:    want{error: assert.NoError, scripts: map[string][]string{}},
		},
		{
			name:    "a pipeline that doesn't parse",
			fetched: fetched{pipeline: resolved("[")},
			want:    want{error: assert.Error},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			doc, err := tt.fetched.document(analyzer.Input{Log: zerolog.Nop()}, "gitlab")
			tt.want.error(t, err)
			if err != nil {
				return
			}
			require.NotNil(t, doc)
			assert.Equal(t, tt.want.project, doc.Project)
			assert.Equal(t, tt.want.scripts, doc.Scripts)
		})
	}
}

func TestReaderNeeds(t *testing.T) {
	t.Parallel()
	const lib = "/api/v4/projects/g%2Flib/repository/"
	routes := projectRoutes()
	routes[lintPath] = route{body: `{"valid": true, "errors": [], "merged_yaml": "build: {}\n", "includes": [
		{"type": "file", "location": "/t.yml", "extra": {"project": "g/lib", "ref": "both"}, "context_project": "g/p"}
	]}`}
	routes[lib+"branches/both"] = route{body: `{"name": "both"}`}
	routes[lib+"tags/both"] = route{body: `{"name": "both"}`}
	type want struct {
		lints    int
		collides bool
		scripts  bool
	}
	tests := []struct {
		name  string
		reads []string
		want  want
	}{
		{name: "the pipeline and the refs read together ask for the pipeline once", reads: []string{need.Pipeline.Name, need.Refs.Name}, want: want{lints: 1, collides: true}},
		{name: "the refs alone read the pipeline first", reads: []string{need.Refs.Name}, want: want{lints: 1, collides: true}},
		{name: "the scripts alone read the pipeline first", reads: []string{need.Scripts.Name}, want: want{lints: 1, scripts: true}},
		{name: "the pipeline alone asks about no ref", reads: []string{need.Pipeline.Name}, want: want{lints: 1}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv, got := server(t, routes)
			var f fetched
			reads := testReader(t, srv, &bytes.Buffer{}).needs(&f)
			var wg sync.WaitGroup
			for _, name := range tt.reads {
				wg.Go(func() { assert.NoError(t, reads[name](t.Context())) })
			}
			wg.Wait()
			require.Len(t, f.pipeline.Includes, 1)
			assert.Equal(t, tt.want, want{
				lints:    len(slices.DeleteFunc(slices.Clone(got.get()), func(p string) bool { return p != lintPath })),
				collides: f.pipeline.Includes[0].Branch && f.pipeline.Includes[0].Tag,
				scripts:  f.scripts,
			})
		})
	}
}
