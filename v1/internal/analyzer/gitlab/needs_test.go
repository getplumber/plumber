package gitlab

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"testing/fstest"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configgitlab "github.com/getplumber/plumber/v1/internal/config/gitlab"
)

func TestFetchedUnresolved(t *testing.T) {
	t.Parallel()
	refused := errors.New("refused")
	tests := []struct {
		name string
		file string
		err  error
		want error
	}{
		{name: "resolved"},
		{name: "invalid: the includes written in the files are the project's own", err: fmt.Errorf("%w: x", errInvalidPipeline)},
		{name: "refused, every include read from the repository", file: "include: a.yml\n", err: refused},
		{name: "refused, an include of another project", file: "include: {project: g/lib, file: a.yml}\n", err: refused, want: refused},
		{name: "refused, no CI file in the repository", err: refused, want: refused},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			files := fstest.MapFS{"a.yml": {Data: []byte("a: {}\n")}}
			if tt.file != "" {
				files["ci.yml"] = &fstest.MapFile{Data: []byte(tt.file)}
			}
			assert.Equal(t, tt.want, (&fetched{pipeline: &model.Pipeline{ConfigPath: "ci.yml", Files: files, LintError: tt.err}}).unresolved())
		})
	}
}

func TestRefuseMemberSettings(t *testing.T) {
	t.Parallel()
	refused := []check.Need{need.ProtectedTags, need.ApprovalRules, need.ApprovalSettings, need.MergeSettings, need.CacheSettings, need.Members}
	tests := []struct {
		name  string
		needs []check.Need
		want  error
	}{
		{name: "the settings of members", needs: refused, want: errNoToken},
		{name: "the public ones are still read", needs: []check.Need{need.Pipeline, need.ProtectedBranches}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			readers := map[string]analyzer.NeedReader{}
			for _, n := range tt.needs {
				readers[n.Name] = func(context.Context) error { return nil }
			}
			refuseMemberSettings(readers)
			for _, n := range tt.needs {
				assert.Equal(t, tt.want, readers[n.Name](t.Context()), n.Name)
			}
		})
	}
}

func TestFetchedDocument(t *testing.T) {
	t.Parallel()
	type want struct {
		error   assert.ErrorAssertionFunc
		project *model.Project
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
		})
	}
}

func TestReaderNeeds(t *testing.T) {
	t.Parallel()
	const lib = "/api/v4/projects/g%2Flib/repository/"
	routes := projectRoutes()
	routes[lintPath] = route{body: `{"valid": true, "errors": [], "merged_yaml": "build: {}\n", "includes": [
		{"type": "file", "location": "/t.yml", "extra": {"project": "g/lib", "ref": "both"}, "context_project": "g/p"},
		{"type": "file", "location": "/u.yml", "extra": {"project": "g/lib", "ref": "lib@1.0"}, "context_project": "g/p"}
	]}`}
	routes["/api/v4/projects/g%2Flib/repository/tags?per_page=100&search=%5Elib%40"] = route{body: `[{"name": "lib@1.2"}]`}
	routes[lib+"branches/both"] = route{body: `{"name": "both"}`}
	routes[lib+"tags/both"] = route{body: `{"name": "both"}`}
	type want struct {
		lints    int
		collides bool
		latest   string
	}
	tests := []struct {
		name  string
		reads []string
		want  want
	}{
		{name: "the pipeline and the refs read together ask for the pipeline once", reads: []string{need.Pipeline.Name, need.IncludeRefs.Name}, want: want{lints: 1, collides: true}},
		{name: "the refs alone read the pipeline first", reads: []string{need.IncludeRefs.Name}, want: want{lints: 1, collides: true}},
		{name: "the scripts alone read the pipeline first", reads: []string{need.Scripts.Name}, want: want{lints: 1}},
		{name: "the includes alone read the pipeline first", reads: []string{need.Includes.Name}, want: want{lints: 1}},
		{name: "the pipeline alone asks about no ref", reads: []string{need.Pipeline.Name}, want: want{lints: 1}},
		{name: "the refs and the versions read together", reads: []string{need.IncludeRefs.Name, need.IncludeVersions.Name}, want: want{lints: 1, collides: true, latest: "1.2"}},
		{name: "the versions alone read the pipeline first", reads: []string{need.IncludeVersions.Name}, want: want{lints: 1, latest: "1.2"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv, got := server(t, routes)
			var f fetched
			reads := testReader(t, srv, &bytes.Buffer{}).needs(&f, configgitlab.Default())
			var wg sync.WaitGroup
			for _, name := range tt.reads {
				wg.Go(func() { assert.NoError(t, reads[name](t.Context())) })
			}
			wg.Wait()
			require.Len(t, f.pipeline.Includes, 2)
			assert.Equal(t, tt.want, want{
				lints:    len(slices.DeleteFunc(slices.Clone(got.get()), func(p string) bool { return p != lintPath })),
				collides: f.pipeline.Includes[0].Plumber.Branch && f.pipeline.Includes[0].Plumber.Tag,
				latest:   f.pipeline.Includes[1].Plumber.Latest,
			})
		})
	}
}

func TestFetchedSettle(t *testing.T) {
	t.Parallel()
	type want struct {
		doc *document.Document
	}
	tests := []struct {
		name    string
		fetched fetched
		want    want
	}{
		{
			name: "every setting read goes on the document",
			fetched: fetched{
				project: &model.Project{Path: "g/p"}, settings: []model.SettingsVariable{{Name: "T"}},
				rules: []model.BranchRule{{Pattern: "main"}}, branches: []string{"main"}, tagRules: []model.TagRule{{Pattern: "**"}}, tags: []string{"v1"},
				approvalRules: []model.ApprovalRule{{Name: "a"}}, approvalSettings: &model.ApprovalSettings{PreventApprovalByAuthor: true}, mergeSettings: &model.MergeSettings{MergeMethod: "ff"},
				cacheSettings: &model.CacheSettings{SeparatedCaches: true}, members: model.MemberCounts{Total: 1}, policyProject: model.PolicyProject{ID: 42},
			},
			want: want{doc: &document.Document{
				Project: &model.Project{Path: "g/p"}, Variables: []model.SettingsVariable{{Name: "T"}},
				BranchRules: []model.BranchRule{{Pattern: "main"}}, Branches: []string{"main"}, TagRules: []model.TagRule{{Pattern: "**"}}, Tags: []string{"v1"},
				ApprovalRules: []model.ApprovalRule{{Name: "a"}}, ApprovalSettings: &model.ApprovalSettings{PreventApprovalByAuthor: true}, MergeSettings: &model.MergeSettings{MergeMethod: "ff"},
				CacheSettings: &model.CacheSettings{SeparatedCaches: true}, Members: model.MemberCounts{Total: 1}, PolicyProject: model.PolicyProject{ID: 42},
			}},
		},
		{name: "nothing read", want: want{doc: &document.Document{}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, want{doc: tt.fetched.settle(&document.Document{})})
		})
	}
}
