package document

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/report"
)

func TestNewRevision(t *testing.T) {
	t.Parallel()
	commit := &model.GitObject{Typename: "Commit", OID: "abc"}
	type want struct {
		revision Revision
	}
	tests := []struct {
		name  string
		given model.Revision
		want  want
	}{
		{name: "nothing found"},
		{
			name: "a tag and a branch",
			given: model.Revision{
				Tag:    &model.GitRef{Name: "v1", Target: &model.GitObject{Typename: "Tag", OID: "1", Target: commit}},
				Branch: &model.GitRef{Name: "v1", Target: commit}, Object: commit, Release: &model.Release{Immutable: true},
			},
			want: want{revision: Revision{Tag: &Head{Commit: "abc"}, Branch: &Head{Commit: "abc"}, Object: commit, Release: &model.Release{Immutable: true}}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.revision, NewRevision(tt.given))
		})
	}
}

func TestTagKey(t *testing.T) {
	t.Parallel()
	type want struct {
		key string
	}
	tests := []struct {
		name string
		sha  string
		want want
	}{
		{name: "a commit in capitals", sha: "ABC", want: want{key: "acme/a@abc"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.key, TagKey("acme/a", tt.sha))
		})
	}
}

func TestDocumentReferences(t *testing.T) {
	t.Parallel()
	const ci, action = ".github/workflows/ci.yml", "a/action.yml"
	long := strings.Repeat("a", MaxFileText)
	type want struct {
		references []Reference
		degraded   []report.Degradation
	}
	tests := []struct {
		name    string
		jobs    []model.Job
		actions []*model.Action
		want    want
	}{
		{name: "none", want: want{references: []Reference{}}},
		{
			name: "steps, calls and the steps of an action",
			jobs: []model.Job{
				{ID: "build", Steps: []model.Step{{Plumber: model.StepFacts{Line: 4}}, {Plumber: model.StepFacts{Line: 5}, Uses: "Acme/CI/Sub@V1"}, {Plumber: model.StepFacts{Line: 6}, Uses: "./a"}}},
				{ID: "call", Uses: "acme/ci/.github/workflows/x.yml@v2", Plumber: model.JobFacts{UsesLine: 9}},
			},
			actions: []*model.Action{{Plumber: model.File{Path: action, Reference: model.Reference{Path: "a"}}, Runs: model.Runs{Steps: []model.Step{{Plumber: model.StepFacts{Line: 3}, Uses: "acme/b@v1"}}}}},
			want: want{references: []Reference{
				{
					Uses: "acme/ci/.github/workflows/x.yml@v2", File: ci, Line: 9, Job: "call", Workflow: true,
					Name: "acme/ci/.github/workflows/x.yml", Owner: "acme", Repository: "acme/ci", Ref: "v2", Revision: "acme/ci@v2",
				},
				{Uses: "Acme/CI/Sub@V1", File: ci, Line: 5, Job: "build", Name: "acme/ci/Sub", Owner: "acme", Repository: "acme/ci", Ref: "V1", Revision: "acme/ci@V1", Key: "acme/ci/Sub@V1"},
				{Uses: "./a", File: ci, Line: 6, Job: "build", Name: "./a", Owner: ".", Repository: "./a", Revision: "./a@", Key: "./a@", Local: true},
				{Uses: "acme/b@v1", File: action, Line: 3, Name: "acme/b", Owner: "acme", Repository: "acme/b", Ref: "v1", Revision: "acme/b@v1", Key: "acme/b@v1"},
			}},
		},
		{
			name:    "a step that names an action next to the imported one",
			jobs:    []model.Job{{ID: "build", Steps: []model.Step{{Plumber: model.StepFacts{Line: 5}, Uses: "acme/ci/a@v2"}}}},
			actions: []*model.Action{{Plumber: model.File{Path: "u", Reference: model.Reference{Owner: "Acme", Repo: "ci", Path: "a", Ref: "v2"}}, Runs: model.Runs{Steps: []model.Step{{Plumber: model.StepFacts{Line: 3}, Uses: "$/inner"}}}}},
			want: want{references: []Reference{
				{Uses: "acme/ci/a@v2", File: ci, Line: 5, Job: "build", Name: "acme/ci/a", Owner: "acme", Repository: "acme/ci", Ref: "v2", Revision: "acme/ci@v2", Key: "acme/ci/a@v2"},
				{Uses: "$/inner", File: "u", Line: 3, Name: "$/inner", Owner: "$", Repository: "$/inner", Revision: "$/inner@", Key: "acme/ci/inner@v2", Local: true},
			}},
		},
		{
			name: "a text that names no repository",
			jobs: []model.Job{{ID: "build", Steps: []model.Step{{Plumber: model.StepFacts{Line: 5}, Uses: "acme@v1"}}}},
			want: want{references: []Reference{{Uses: "acme@v1", File: ci, Line: 5, Job: "build", Ref: "v1"}}},
		},
		{
			name: "past the text of a file",
			jobs: []model.Job{{ID: "build", Steps: []model.Step{{Plumber: model.StepFacts{Line: 5}, Uses: "acme/a@v1"}, {Plumber: model.StepFacts{Line: 6}, Uses: long}}}},
			want: want{
				references: []Reference{
					{Uses: "acme/a@v1", File: ci, Line: 5, Job: "build", Name: "acme/a", Owner: "acme", Repository: "acme/a", Ref: "v1", Revision: "acme/a@v1", Key: "acme/a@v1"},
				},
				degraded: []report.Degradation{{Subject: "the references of " + ci, Reason: "the file has too many of them"}},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			doc := &Document{
				Workflows: []*model.Workflow{{Plumber: model.File{Path: ci}, Jobs: tt.jobs}},
				Imports:   Imports{Actions: tt.actions}, Degraded: &analyzer.Degraded{},
			}
			assert.Equal(t, tt.want.references, doc.References())
			assert.Equal(t, tt.want.references, doc.References())
			assert.Equal(t, tt.want.degraded, doc.Degraded.List())
		})
	}
}
