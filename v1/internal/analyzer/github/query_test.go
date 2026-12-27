package github

import (
	"errors"
	"testing"

	ghapi "github.com/cli/go-gh/v2/pkg/api"
	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
)

func TestDefinitionsQuery(t *testing.T) {
	t.Parallel()
	type want struct {
		query     string
		variables map[string]any
	}
	tests := []struct {
		name    string
		imports []imported
		want    want
	}{
		{
			name: "an action and a workflow, every value in a variable",
			imports: []imported{
				{ref: model.Reference{Owner: "acme", Repo: "a", Path: "sub", Ref: "v1"}},
				{ref: model.Reference{Owner: "acme", Repo: "b", Path: "w.yml", Ref: "v2"}, workflow: true},
			},
			want: want{
				query: "query($commit0:String!,$owner0:String!,$name0:String!,$file_yml0:String!,$file_yaml0:String!,$dockerfile0:String!," +
					"$commit1:String!,$owner1:String!,$name1:String!,$file1:String!) {\n" +
					"r0: repository(owner:$owner0,name:$name0) { commit: object(expression:$commit0) { oid } files: object(expression:$commit0) { ... on Commit {" +
					" file_yml: file(path:$file_yml0) { " + blobFields + " } file_yaml: file(path:$file_yaml0) { " + blobFields + " }" +
					" dockerfile: file(path:$dockerfile0) { mode } } } }\n" +
					"r1: repository(owner:$owner1,name:$name1) { commit: object(expression:$commit1) { oid } files: object(expression:$commit1) { ... on Commit {" +
					" file: file(path:$file1) { " + blobFields + " } } } }\n}",
				variables: map[string]any{
					"owner0": "acme", "name0": "a", "commit0": "v1^{commit}",
					"file_yml0": "sub/action.yml", "file_yaml0": "sub/action.yaml", "dockerfile0": "sub/Dockerfile",
					"owner1": "acme", "name1": "b", "commit1": "v2^{commit}", "file1": "w.yml",
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			query, variables := definitionsQuery(tt.imports)
			assert.Equal(t, tt.want.query, query)
			assert.Equal(t, tt.want.variables, variables)
		})
	}
}

func TestFailures(t *testing.T) {
	t.Parallel()
	item := ghapi.GraphQLErrorItem{Type: "NOT_FOUND", Path: []any{"r1"}}
	whole := &ghapi.GraphQLError{Errors: []ghapi.GraphQLErrorItem{item, {Type: "RATE_LIMITED"}}}
	boom := errors.New("boom")
	type want struct {
		failed map[string]error
		error  error
	}
	tests := []struct {
		name string
		err  error
		want want
	}{
		{name: "no error"},
		{name: "one import", err: &ghapi.GraphQLError{Errors: []ghapi.GraphQLErrorItem{item}}, want: want{
			failed: map[string]error{"r1": &ghapi.GraphQLError{Errors: []ghapi.GraphQLErrorItem{item}}},
		}},
		{name: "a file that isn't there", err: &ghapi.GraphQLError{Errors: []ghapi.GraphQLErrorItem{{Type: "NOT_FOUND", Path: []any{"r1", "files", "file_yaml"}}}}, want: want{
			failed: map[string]error{},
		}},
		{name: "the whole query", err: whole, want: want{error: whole}},
		{name: "the call", err: boom, want: want{error: boom}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			failed, err := failures(tt.err)
			assert.Equal(t, tt.want.failed, failed)
			assert.Equal(t, tt.want.error, err)
		})
	}
}

func TestImportedDefinition(t *testing.T) {
	t.Parallel()
	text := "runs: {}"
	imp := imported{ref: model.Reference{Owner: "acme", Repo: "a", Ref: "v1"}}
	answered := func(files map[string]*entry) *repositoryAnswer {
		a := &repositoryAnswer{Files: files}
		a.Commit = &struct {
			OID string `json:"oid"`
		}{OID: "abc"}
		return a
	}
	type want struct {
		definition definition
	}
	tests := []struct {
		name   string
		answer *repositoryAnswer
		want   want
	}{
		{name: "no answer", want: want{definition: definition{err: errors.New("GitHub gave no answer for it")}}},
		{
			name:   "action.yaml",
			answer: answered(map[string]*entry{"file_yaml": {Object: &blob{Text: &text}}}),
			want:   want{definition: definition{commit: "abc", path: "action.yaml", text: text}},
		},
		{
			name:   "truncated",
			answer: answered(map[string]*entry{"file_yml": {Object: &blob{Text: &text, IsTruncated: true}}}),
			want:   want{definition: definition{err: errors.New("action.yml is binary or too large")}},
		},
		{
			name:   "symbolic link",
			answer: answered(map[string]*entry{"file_yml": {Mode: symlink, Object: &blob{Text: &text}}}),
			want:   want{definition: definition{err: errors.New("action.yml is a symbolic link")}},
		},
		{name: "Dockerfile alone", answer: answered(map[string]*entry{dockerfile: {}})},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := imp.definition(tt.answer)
			assert.Equal(t, tt.want.definition.commit, got.commit)
			assert.Equal(t, tt.want.definition.path, got.path)
			assert.Equal(t, tt.want.definition.text, got.text)
			if tt.want.definition.err == nil {
				assert.NoError(t, got.err)
			} else {
				assert.EqualError(t, got.err, tt.want.definition.err.Error())
			}
		})
	}
}
